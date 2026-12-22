// Hacko TURN server. STUN and TURN over UDP and TCP, IPv4 relay.
// Build: make hacko-turn
//
// Supports binding, allocate, refresh, create permission, channel bind,
// send and data indications, channel data, long term credentials and
// time limited REST style credentials:
//   username = expiryUnix:userid
//   password = base64(HMAC-SHA1(secret, username))
// No TLS, no IPv6 relay, no TCP relay to peers.
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <iostream>
#include <map>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <vector>

static const uint32_t MAGIC = 0x2112a442u;
static const int DEFAULT_LIFETIME = 600;
static const int MAX_LIFETIME = 3600;
static const int PERMISSION_LIFETIME = 300;
static const int CHANNEL_LIFETIME = 600;
static const int NONCE_LIFETIME = 600;

struct Config {
  std::string listenIp = "0.0.0.0";
  int port = 3478;
  std::string realm = "hacko";
  std::string secret;
  std::string externalIp;
  int relayMin = 49152;
  int relayMax = 65535;
  int maxAllocations = 512;
  bool allowAnonymous = false;
  std::map<std::string, std::string> users;  // static user -> password
};
static Config g_cfg;
static volatile sig_atomic_t g_stop = 0;
static void onSignal(int) { g_stop = 1; }

static std::string envOr(const char* a, const char* b, const std::string& dflt) {
  const char* v = std::getenv(a);
  if (v && *v) return v;
  if (b) {
    v = std::getenv(b);
    if (v && *v) return v;
  }
  return dflt;
}
static bool parseInt(const std::string& s, int& out) {
  if (s.empty()) return false;
  char* end = nullptr;
  long v = std::strtol(s.c_str(), &end, 10);
  if (!end || *end) return false;
  out = static_cast<int>(v);
  return true;
}

// ---------- small crypto helpers ----------
static std::string md5(const std::string& in) {
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(in.data(), in.size(), out, &len, EVP_md5(), nullptr);
  return std::string(reinterpret_cast<char*>(out), len);
}
static std::string hmacSha1(const std::string& key, const std::string& msg) {
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()),
       reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), out,
       &len);
  return std::string(reinterpret_cast<char*>(out), len);
}
static std::string b64Encode(const std::string& in) {
  static const char* t =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  for (size_t i = 0; i < in.size(); i += 3) {
    size_t n = std::min<size_t>(3, in.size() - i);
    unsigned v = static_cast<unsigned char>(in[i]) << 16;
    if (n > 1) v |= static_cast<unsigned char>(in[i + 1]) << 8;
    if (n > 2) v |= static_cast<unsigned char>(in[i + 2]);
    out += t[(v >> 18) & 63];
    out += t[(v >> 12) & 63];
    out += n > 1 ? t[(v >> 6) & 63] : '=';
    out += n > 2 ? t[v & 63] : '=';
  }
  return out;
}
static bool constEqual(const std::string& a, const std::string& b) {
  unsigned diff = static_cast<unsigned>(a.size() ^ b.size());
  size_t n = std::max(a.size(), b.size());
  for (size_t i = 0; i < n; i++) {
    unsigned char ca = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
    unsigned char cb = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
    diff |= static_cast<unsigned>(ca ^ cb);
  }
  return diff == 0;
}
static uint32_t crc32(const unsigned char* data, size_t len) {
  uint32_t crc = 0xffffffffu;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int j = 0; j < 8; j++)
      crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
  }
  return crc ^ 0xffffffffu;
}
static std::string randomHex(size_t bytes) {
  std::string raw(bytes, '\0');
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&raw[0]),
                 static_cast<int>(bytes)) != 1)
    return "";
  static const char* d = "0123456789abcdef";
  std::string out;
  for (unsigned char c : raw) {
    out += d[c >> 4];
    out += d[c & 15];
  }
  return out;
}

// ---------- STUN message ----------
enum Method {
  M_BINDING = 0x001,
  M_ALLOCATE = 0x003,
  M_REFRESH = 0x004,
  M_SEND = 0x006,
  M_DATA = 0x007,
  M_CREATE_PERMISSION = 0x008,
  M_CHANNEL_BIND = 0x009,
};
enum Class { C_REQUEST = 0, C_INDICATION = 1, C_SUCCESS = 2, C_ERROR = 3 };
enum Attr {
  A_MAPPED = 0x0001,
  A_USERNAME = 0x0006,
  A_INTEGRITY = 0x0008,
  A_ERROR = 0x0009,
  A_CHANNEL = 0x000c,
  A_LIFETIME = 0x000d,
  A_XOR_PEER = 0x0012,
  A_DATA = 0x0013,
  A_REALM = 0x0014,
  A_NONCE = 0x0015,
  A_XOR_RELAYED = 0x0016,
  A_REQ_FAMILY = 0x0017,
  A_XOR_MAPPED = 0x0020,
  A_REQ_TRANSPORT = 0x0019,
  A_FINGERPRINT = 0x8028,
};

static uint16_t msgType(int method, int cls) {
  uint16_t t = static_cast<uint16_t>(
      (method & 0x000f) | ((method & 0x0070) << 1) | ((method & 0x0f80) << 2));
  if (cls == C_INDICATION) t |= 0x0010;
  if (cls == C_SUCCESS) t |= 0x0100;
  if (cls == C_ERROR) t |= 0x0110;
  return t;
}
static int typeMethod(uint16_t t) {
  return (t & 0x000f) | ((t >> 1) & 0x0070) | ((t >> 2) & 0x0f80);
}
static int typeClass(uint16_t t) {
  bool c0 = (t & 0x0010) != 0;
  bool c1 = (t & 0x0100) != 0;
  if (c1 && c0) return C_ERROR;
  if (c1) return C_SUCCESS;
  if (c0) return C_INDICATION;
  return C_REQUEST;
}

struct Attribute {
  uint16_t type;
  std::string value;
  size_t offset;  // in raw message
};
struct Message {
  uint16_t type = 0;
  int method = 0;
  int cls = 0;
  std::string txn;  // 12 bytes
  std::string raw;
  std::vector<Attribute> attrs;
  const Attribute* find(uint16_t t) const {
    for (auto& a : attrs)
      if (a.type == t) return &a;
    return nullptr;
  }
  std::vector<const Attribute*> findAll(uint16_t t) const {
    std::vector<const Attribute*> out;
    for (auto& a : attrs)
      if (a.type == t) out.push_back(&a);
    return out;
  }
};

static void put16(std::string& s, uint16_t v) {
  s += static_cast<char>(v >> 8);
  s += static_cast<char>(v & 0xff);
}
static void put32(std::string& s, uint32_t v) {
  s += static_cast<char>(v >> 24);
  s += static_cast<char>((v >> 16) & 0xff);
  s += static_cast<char>((v >> 8) & 0xff);
  s += static_cast<char>(v & 0xff);
}
static uint16_t get16(const std::string& s, size_t off) {
  return static_cast<uint16_t>(
      (static_cast<unsigned char>(s[off]) << 8) |
      static_cast<unsigned char>(s[off + 1]));
}
static uint32_t get32(const std::string& s, size_t off) {
  return (static_cast<uint32_t>(static_cast<unsigned char>(s[off])) << 24) |
         (static_cast<uint32_t>(static_cast<unsigned char>(s[off + 1])) << 16) |
         (static_cast<uint32_t>(static_cast<unsigned char>(s[off + 2])) << 8) |
         static_cast<uint32_t>(static_cast<unsigned char>(s[off + 3]));
}

static bool parseMessage(const std::string& raw, Message& msg) {
  if (raw.size() < 20) return false;
  if (raw[0] & 0xc0) return false;
  uint16_t len = get16(raw, 2);
  if (len % 4 != 0) return false;
  if (raw.size() < 20u + len) return false;
  if (get32(raw, 4) != MAGIC) return false;
  msg.type = get16(raw, 0);
  msg.method = typeMethod(msg.type);
  msg.cls = typeClass(msg.type);
  msg.txn = raw.substr(8, 12);
  msg.raw = raw.substr(0, 20 + len);
  size_t off = 20;
  size_t end = 20 + len;
  while (off + 4 <= end) {
    uint16_t t = get16(raw, off);
    uint16_t alen = get16(raw, off + 2);
    if (off + 4 + alen > end) return false;
    Attribute a;
    a.type = t;
    a.value = raw.substr(off + 4, alen);
    a.offset = off;
    msg.attrs.push_back(std::move(a));
    off += 4 + ((alen + 3) & ~3u);
  }
  return off == end;
}

static std::string attrBytes(uint16_t type, const std::string& value) {
  std::string out;
  put16(out, type);
  put16(out, static_cast<uint16_t>(value.size()));
  out += value;
  while (out.size() % 4) out += '\0';
  return out;
}
static std::string u32Attr(uint16_t type, uint32_t v) {
  std::string val;
  put32(val, v);
  return attrBytes(type, val);
}
static std::string addrAttr(uint16_t type, uint32_t ipHost, uint16_t port,
                            bool xorIt) {
  std::string val;
  val += '\0';
  val += static_cast<char>(0x01);  // IPv4
  put16(val, xorIt ? static_cast<uint16_t>(port ^ (MAGIC >> 16)) : port);
  put32(val, xorIt ? (ipHost ^ MAGIC) : ipHost);
  return attrBytes(type, val);
}
// Reads an XOR address attribute. Returns false if not IPv4 shaped.
static bool readXorAddr(const std::string& v, sockaddr_in& out) {
  if (v.size() != 8 || v[1] != 0x01) return false;
  uint16_t port = static_cast<uint16_t>(get16(v, 2) ^ (MAGIC >> 16));
  uint32_t ip = get32(v, 4) ^ MAGIC;
  std::memset(&out, 0, sizeof(out));
  out.sin_family = AF_INET;
  out.sin_port = htons(port);
  out.sin_addr.s_addr = htonl(ip);
  return true;
}

// Builds a message. If key is not empty, adds MESSAGE-INTEGRITY.
// Always adds FINGERPRINT last.
static std::string buildMessage(int method, int cls, const std::string& txn,
                                const std::string& attrs,
                                const std::string& key) {
  std::string body = attrs;
  size_t totalLen = body.size() + (key.empty() ? 0 : 24) + 8;
  std::string header;
  put16(header, msgType(method, cls));
  put16(header, static_cast<uint16_t>(totalLen));
  put32(header, MAGIC);
  header += txn;
  if (!key.empty()) {
    // Integrity covers the header with length set to include the
    // integrity attribute but not the fingerprint.
    std::string h = header;
    size_t miLen = body.size() + 24;
    h[2] = static_cast<char>(miLen >> 8);
    h[3] = static_cast<char>(miLen & 0xff);
    body += attrBytes(A_INTEGRITY, hmacSha1(key, h + body));
  }
  std::string msg = header + body;
  uint32_t fp = crc32(reinterpret_cast<const unsigned char*>(msg.data()),
                      msg.size()) ^
                0x5354554eu;
  msg += u32Attr(A_FINGERPRINT, fp);
  return msg;
}

static bool verifyIntegrity(const Message& msg, const std::string& key) {
  const Attribute* mi = msg.find(A_INTEGRITY);
  if (!mi || mi->value.size() != 20) return false;
  std::string head = msg.raw.substr(0, mi->offset);
  size_t adjLen = (mi->offset - 20) + 24;
  head[2] = static_cast<char>(adjLen >> 8);
  head[3] = static_cast<char>(adjLen & 0xff);
  return constEqual(hmacSha1(key, head), mi->value);
}

// ---------- server state ----------
struct Client {
  bool tcp = false;
  int fd = -1;           // tcp only
  sockaddr_in addr{};    // client address as seen
  std::string key() const {
    if (tcp) return "tcp:" + std::to_string(fd);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "udp:%u:%u",
                  ntohl(addr.sin_addr.s_addr), ntohs(addr.sin_port));
    return buf;
  }
};
struct Channel {
  sockaddr_in peer{};
  std::time_t expires = 0;
};
struct Allocation {
  Client client;
  std::string username;
  std::string key;  // long term key, empty when anonymous
  int relayFd = -1;
  sockaddr_in relayAddr{};
  uint32_t advertisedIp = 0;  // host order
  std::time_t expires = 0;
  std::map<uint32_t, std::time_t> permissions;  // peer ip host order
  std::map<uint16_t, Channel> channels;
};
struct TcpClient {
  sockaddr_in addr{};
  std::string in;
  std::string out;
};

static int g_udpFd = -1;
static int g_tcpFd = -1;
static std::map<std::string, Allocation> g_allocs;   // client key
static std::map<int, std::string> g_relayOwner;      // relay fd -> client key
static std::map<int, TcpClient> g_tcpClients;
static std::map<std::string, std::time_t> g_nonces;

static void setNonBlocking(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

// UDP send. Some sandboxes block sendto to a new address but allow a
// connected socket, so fall back to connect, send, disconnect. On a
// normal server the first sendto works and this never runs.
static void sendUdp(int fd, const sockaddr_in& addr, const std::string& data) {
  ssize_t n = sendto(fd, data.data(), data.size(), 0,
                     reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
  if (n >= 0 || errno != EPERM) return;
  if (connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) < 0)
    return;
  send(fd, data.data(), data.size(), 0);
  sockaddr unspec{};
  unspec.sa_family = AF_UNSPEC;
  connect(fd, &unspec, sizeof(sa_family_t));
}

static void sendToClient(const Client& client, const std::string& data) {
  if (!client.tcp) {
    sendUdp(g_udpFd, client.addr, data);
    return;
  }
  auto it = g_tcpClients.find(client.fd);
  if (it == g_tcpClients.end()) return;
  if (it->second.out.size() + data.size() > 1024 * 1024) {
    // Slow reader. Drop the connection rather than stall everyone.
    shutdown(client.fd, SHUT_RDWR);
    return;
  }
  it->second.out += data;
}

static std::string newNonce() {
  std::string n = randomHex(16);
  if (!n.empty()) g_nonces[n] = std::time(nullptr) + NONCE_LIFETIME;
  return n;
}

static void sendError(const Client& client, const Message& req, int code,
                      const std::string& reason, bool challenge,
                      const std::string& key = "") {
  std::string val;
  put32(val, static_cast<uint32_t>((code / 100) << 8 | (code % 100)));
  val += reason;
  std::string attrs = attrBytes(A_ERROR, val);
  if (challenge) {
    attrs += attrBytes(A_REALM, g_cfg.realm);
    attrs += attrBytes(A_NONCE, newNonce());
  }
  sendToClient(client,
               buildMessage(req.method, C_ERROR, req.txn, attrs, key));
}

// Returns 0 ok, else an error code to send back as a challenge.
static int checkAuth(const Message& msg, std::string& username,
                     std::string& key) {
  const Attribute* user = msg.find(A_USERNAME);
  const Attribute* realm = msg.find(A_REALM);
  const Attribute* nonce = msg.find(A_NONCE);
  const Attribute* mi = msg.find(A_INTEGRITY);
  if (!user || !mi) {
    if (g_cfg.allowAnonymous && !user && !mi) {
      username = "anonymous";
      key = "";
      return 0;
    }
    return 401;
  }
  username = user->value;
  if (username.empty() || username.size() > 512) return 401;
  if (!realm || realm->value != g_cfg.realm) return 401;
  if (!nonce) return 401;
  auto nit = g_nonces.find(nonce->value);
  if (nit == g_nonces.end() || nit->second <= std::time(nullptr)) return 438;

  std::string password;
  auto uit = g_cfg.users.find(username);
  if (uit != g_cfg.users.end()) {
    password = uit->second;
  } else if (!g_cfg.secret.empty()) {
    // REST style: expiry:userid, or just expiry.
    size_t colon = username.find(':');
    std::string head = username.substr(0, colon);
    bool digits = !head.empty() && head.size() <= 12;
    for (char c : head)
      if (c < '0' || c > '9') digits = false;
    if (!digits) return 401;
    if (colon != std::string::npos && colon + 1 >= username.size())
      return 401;
    long long expiry = std::strtoll(head.c_str(), nullptr, 10);
    if (expiry <= static_cast<long long>(std::time(nullptr))) return 401;
    password = b64Encode(hmacSha1(g_cfg.secret, username));
  } else {
    return 401;
  }
  key = md5(username + ":" + g_cfg.realm + ":" + password);
  if (!verifyIntegrity(msg, key)) return 401;
  return 0;
}

static uint32_t advertisedIpFor(const Client& client) {
  if (!g_cfg.externalIp.empty()) {
    in_addr a{};
    if (inet_pton(AF_INET, g_cfg.externalIp.c_str(), &a) == 1)
      return ntohl(a.s_addr);
  }
  if (g_cfg.listenIp != "0.0.0.0") {
    in_addr a{};
    if (inet_pton(AF_INET, g_cfg.listenIp.c_str(), &a) == 1)
      return ntohl(a.s_addr);
  }
  // Local address on the route to this client.
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd >= 0) {
    sockaddr_in local{};
    socklen_t len = sizeof(local);
    if (connect(fd, reinterpret_cast<const sockaddr*>(&client.addr),
                sizeof(client.addr)) == 0 &&
        getsockname(fd, reinterpret_cast<sockaddr*>(&local), &len) == 0 &&
        local.sin_addr.s_addr != 0) {
      close(fd);
      return ntohl(local.sin_addr.s_addr);
    }
    close(fd);
  }
  return ntohl(inet_addr("127.0.0.1"));
}

static void dropAllocation(const std::string& clientKey) {
  auto it = g_allocs.find(clientKey);
  if (it == g_allocs.end()) return;
  if (it->second.relayFd >= 0) {
    g_relayOwner.erase(it->second.relayFd);
    close(it->second.relayFd);
  }
  g_allocs.erase(it);
}

static void handleAllocate(const Client& client, const Message& msg) {
  std::string username, key;
  int auth = checkAuth(msg, username, key);
  if (auth) {
    sendError(client, msg, auth,
              auth == 438 ? "Stale Nonce" : "Unauthorized", true);
    return;
  }
  const Attribute* transport = msg.find(A_REQ_TRANSPORT);
  if (!transport || transport->value.size() != 4) {
    sendError(client, msg, 400, "Bad Request", false, key);
    return;
  }
  if (static_cast<unsigned char>(transport->value[0]) != 17) {
    sendError(client, msg, 442, "Unsupported Transport Protocol", false, key);
    return;
  }
  const Attribute* family = msg.find(A_REQ_FAMILY);
  if (family && !family->value.empty() &&
      static_cast<unsigned char>(family->value[0]) != 0x01) {
    sendError(client, msg, 440, "Address Family not Supported", false, key);
    return;
  }
  int lifetime = DEFAULT_LIFETIME;
  const Attribute* life = msg.find(A_LIFETIME);
  if (life && life->value.size() == 4) {
    uint32_t want = get32(life->value, 0);
    if (want > 0)
      lifetime = static_cast<int>(
          std::min<uint32_t>(want, static_cast<uint32_t>(MAX_LIFETIME)));
  }

  std::string clientKey = client.key();
  auto existing = g_allocs.find(clientKey);
  if (existing != g_allocs.end()) {
    if (existing->second.username != username) {
      sendError(client, msg, 437, "Allocation Mismatch", false, key);
      return;
    }
    // Retransmit or repeat allocate: hand back the same relay address.
    Allocation& a = existing->second;
    long left = static_cast<long>(a.expires - std::time(nullptr));
    if (left < 0) left = 0;
    std::string attrs;
    attrs += addrAttr(A_XOR_RELAYED, a.advertisedIp,
                      ntohs(a.relayAddr.sin_port), true);
    attrs += addrAttr(A_XOR_MAPPED, ntohl(client.addr.sin_addr.s_addr),
                      ntohs(client.addr.sin_port), true);
    attrs += u32Attr(A_LIFETIME, static_cast<uint32_t>(left));
    sendToClient(client,
                 buildMessage(msg.method, C_SUCCESS, msg.txn, attrs, key));
    return;
  }
  if (static_cast<int>(g_allocs.size()) >= g_cfg.maxAllocations) {
    sendError(client, msg, 486, "Allocation Quota Reached", false, key);
    return;
  }

  // Pick a relay port in range.
  int relayFd = -1;
  sockaddr_in relayAddr{};
  int range = g_cfg.relayMax - g_cfg.relayMin + 1;
  unsigned start = 0;
  std::string rnd = randomHex(2);
  if (rnd.size() == 4) start = static_cast<unsigned>(std::strtol(rnd.c_str(), nullptr, 16));
  for (int i = 0; i < range && relayFd < 0; i++) {
    int port = g_cfg.relayMin + static_cast<int>((start + i) % range);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) break;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (inet_pton(AF_INET, g_cfg.listenIp.c_str(), &addr.sin_addr) != 1)
      addr.sin_addr.s_addr = INADDR_ANY;
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
      relayFd = fd;
      relayAddr = addr;
    } else {
      close(fd);
    }
  }
  if (relayFd < 0) {
    sendError(client, msg, 508, "Insufficient Capacity", false, key);
    return;
  }
  setNonBlocking(relayFd);

  Allocation a;
  a.client = client;
  a.username = username;
  a.key = key;
  a.relayFd = relayFd;
  a.relayAddr = relayAddr;
  a.advertisedIp = advertisedIpFor(client);
  a.expires = std::time(nullptr) + lifetime;
  g_allocs[clientKey] = std::move(a);
  g_relayOwner[relayFd] = clientKey;
  Allocation& saved = g_allocs[clientKey];

  std::string attrs;
  attrs += addrAttr(A_XOR_RELAYED, saved.advertisedIp,
                    ntohs(saved.relayAddr.sin_port), true);
  attrs += addrAttr(A_XOR_MAPPED, ntohl(client.addr.sin_addr.s_addr),
                    ntohs(client.addr.sin_port), true);
  attrs += u32Attr(A_LIFETIME, static_cast<uint32_t>(lifetime));
  sendToClient(client,
               buildMessage(msg.method, C_SUCCESS, msg.txn, attrs, key));
  std::cerr << "hacko-turn allocation relay port "
            << ntohs(saved.relayAddr.sin_port) << " lifetime " << lifetime
            << "\n";
}

// Shared auth plus allocation lookup for refresh, permission, channel bind.
static Allocation* authedAllocation(const Client& client, const Message& msg,
                                    std::string& key) {
  std::string username;
  int auth = checkAuth(msg, username, key);
  if (auth) {
    sendError(client, msg, auth,
              auth == 438 ? "Stale Nonce" : "Unauthorized", true);
    return nullptr;
  }
  auto it = g_allocs.find(client.key());
  if (it == g_allocs.end() || it->second.username != username) {
    sendError(client, msg, 437, "Allocation Mismatch", false, key);
    return nullptr;
  }
  return &it->second;
}

static void handleRefresh(const Client& client, const Message& msg) {
  std::string key;
  Allocation* a = authedAllocation(client, msg, key);
  if (!a) return;
  int lifetime = DEFAULT_LIFETIME;
  const Attribute* life = msg.find(A_LIFETIME);
  if (life && life->value.size() == 4) {
    uint32_t want = get32(life->value, 0);
    lifetime = static_cast<int>(
        std::min<uint32_t>(want, static_cast<uint32_t>(MAX_LIFETIME)));
  }
  std::string attrs = u32Attr(A_LIFETIME, static_cast<uint32_t>(lifetime));
  sendToClient(client,
               buildMessage(msg.method, C_SUCCESS, msg.txn, attrs, key));
  if (lifetime == 0) {
    dropAllocation(client.key());
  } else {
    a->expires = std::time(nullptr) + lifetime;
  }
}

static void handleCreatePermission(const Client& client, const Message& msg) {
  std::string key;
  Allocation* a = authedAllocation(client, msg, key);
  if (!a) return;
  auto peers = msg.findAll(A_XOR_PEER);
  if (peers.empty()) {
    sendError(client, msg, 400, "Bad Request", false, key);
    return;
  }
  std::time_t until = std::time(nullptr) + PERMISSION_LIFETIME;
  for (auto* p : peers) {
    sockaddr_in peer{};
    if (!readXorAddr(p->value, peer)) {
      sendError(client, msg, 400, "Bad Request", false, key);
      return;
    }
    a->permissions[ntohl(peer.sin_addr.s_addr)] = until;
  }
  sendToClient(client,
               buildMessage(msg.method, C_SUCCESS, msg.txn, "", key));
}

static void handleChannelBind(const Client& client, const Message& msg) {
  std::string key;
  Allocation* a = authedAllocation(client, msg, key);
  if (!a) return;
  const Attribute* chan = msg.find(A_CHANNEL);
  const Attribute* peerAttr = msg.find(A_XOR_PEER);
  if (!chan || chan->value.size() != 4 || !peerAttr) {
    sendError(client, msg, 400, "Bad Request", false, key);
    return;
  }
  uint16_t number = get16(chan->value, 0);
  sockaddr_in peer{};
  if (number < 0x4000 || number > 0x7fff || !readXorAddr(peerAttr->value, peer)) {
    sendError(client, msg, 400, "Bad Request", false, key);
    return;
  }
  auto existing = a->channels.find(number);
  if (existing != a->channels.end() &&
      (existing->second.peer.sin_addr.s_addr != peer.sin_addr.s_addr ||
       existing->second.peer.sin_port != peer.sin_port)) {
    sendError(client, msg, 400, "Bad Request", false, key);
    return;
  }
  for (auto& kv : a->channels) {
    if (kv.first != number &&
        kv.second.peer.sin_addr.s_addr == peer.sin_addr.s_addr &&
        kv.second.peer.sin_port == peer.sin_port) {
      sendError(client, msg, 400, "Bad Request", false, key);
      return;
    }
  }
  Channel ch;
  ch.peer = peer;
  ch.expires = std::time(nullptr) + CHANNEL_LIFETIME;
  a->channels[number] = ch;
  std::time_t& perm = a->permissions[ntohl(peer.sin_addr.s_addr)];
  perm = std::max(perm, std::time(nullptr) + PERMISSION_LIFETIME);
  sendToClient(client,
               buildMessage(msg.method, C_SUCCESS, msg.txn, "", key));
}

static bool hasPermission(const Allocation& a, const sockaddr_in& peer) {
  auto it = a.permissions.find(ntohl(peer.sin_addr.s_addr));
  if (it != a.permissions.end() && it->second > std::time(nullptr))
    return true;
  for (auto& kv : a.channels) {
    if (kv.second.expires > std::time(nullptr) &&
        kv.second.peer.sin_addr.s_addr == peer.sin_addr.s_addr &&
        kv.second.peer.sin_port == peer.sin_port)
      return true;
  }
  return false;
}

static void handleSendIndication(const Client& client, const Message& msg) {
  auto it = g_allocs.find(client.key());
  if (it == g_allocs.end()) return;
  const Attribute* peerAttr = msg.find(A_XOR_PEER);
  const Attribute* data = msg.find(A_DATA);
  if (!peerAttr || !data) return;
  sockaddr_in peer{};
  if (!readXorAddr(peerAttr->value, peer)) return;
  if (!hasPermission(it->second, peer)) return;
  sendUdp(it->second.relayFd, peer, data->value);
}

static void handleChannelData(const Client& client, uint16_t number,
                              const std::string& data) {
  auto it = g_allocs.find(client.key());
  if (it == g_allocs.end()) return;
  auto ch = it->second.channels.find(number);
  if (ch == it->second.channels.end() ||
      ch->second.expires <= std::time(nullptr))
    return;
  sendUdp(it->second.relayFd, ch->second.peer, data);
}

static void handleMessage(const Client& client, const std::string& raw) {
  if (raw.size() >= 4 && (static_cast<unsigned char>(raw[0]) & 0xc0) == 0x40) {
    uint16_t number = get16(raw, 0);
    uint16_t len = get16(raw, 2);
    if (raw.size() >= 4u + len)
      handleChannelData(client, number, raw.substr(4, len));
    return;
  }
  Message msg;
  if (!parseMessage(raw, msg)) return;
  if (msg.cls == C_INDICATION) {
    if (msg.method == M_SEND) handleSendIndication(client, msg);
    return;
  }
  if (msg.cls != C_REQUEST) return;
  switch (msg.method) {
    case M_BINDING: {
      std::string attrs;
      attrs += addrAttr(A_XOR_MAPPED, ntohl(client.addr.sin_addr.s_addr),
                        ntohs(client.addr.sin_port), true);
      attrs += addrAttr(A_MAPPED, ntohl(client.addr.sin_addr.s_addr),
                        ntohs(client.addr.sin_port), false);
      sendToClient(client,
                   buildMessage(msg.method, C_SUCCESS, msg.txn, attrs, ""));
      break;
    }
    case M_ALLOCATE:
      handleAllocate(client, msg);
      break;
    case M_REFRESH:
      handleRefresh(client, msg);
      break;
    case M_CREATE_PERMISSION:
      handleCreatePermission(client, msg);
      break;
    case M_CHANNEL_BIND:
      handleChannelBind(client, msg);
      break;
    default:
      sendError(client, msg, 400, "Bad Request", false);
      break;
  }
}

static void handleRelayData(int relayFd) {
  auto owner = g_relayOwner.find(relayFd);
  if (owner == g_relayOwner.end()) return;
  auto ait = g_allocs.find(owner->second);
  if (ait == g_allocs.end()) return;
  Allocation& a = ait->second;
  std::vector<char> buf(65536);
  sockaddr_in peer{};
  socklen_t plen = sizeof(peer);
  ssize_t n = recvfrom(relayFd, buf.data(), buf.size(), 0,
                       reinterpret_cast<sockaddr*>(&peer), &plen);
  if (n < 0) return;
  if (!hasPermission(a, peer)) return;
  std::string data(buf.data(), static_cast<size_t>(n));

  for (auto& kv : a.channels) {
    if (kv.second.expires > std::time(nullptr) &&
        kv.second.peer.sin_addr.s_addr == peer.sin_addr.s_addr &&
        kv.second.peer.sin_port == peer.sin_port) {
      std::string frame;
      put16(frame, kv.first);
      put16(frame, static_cast<uint16_t>(data.size()));
      frame += data;
      if (a.client.tcp)
        while (frame.size() % 4) frame += '\0';
      sendToClient(a.client, frame);
      return;
    }
  }
  // Data indication with a fresh transaction id.
  std::string txn = randomHex(6);
  std::string rawTxn;
  for (size_t i = 0; i + 1 < txn.size(); i += 2)
    rawTxn += static_cast<char>(std::strtol(txn.substr(i, 2).c_str(), nullptr, 16));
  while (rawTxn.size() < 12) rawTxn += '\0';
  std::string attrs;
  attrs += addrAttr(A_XOR_PEER, ntohl(peer.sin_addr.s_addr),
                    ntohs(peer.sin_port), true);
  attrs += attrBytes(A_DATA, data);
  sendToClient(a.client,
               buildMessage(M_DATA, C_INDICATION, rawTxn, attrs, ""));
}

static void sweep() {
  std::time_t now = std::time(nullptr);
  std::vector<std::string> dead;
  for (auto& kv : g_allocs) {
    if (kv.second.expires <= now) {
      dead.push_back(kv.first);
      continue;
    }
    for (auto it = kv.second.permissions.begin();
         it != kv.second.permissions.end();) {
      if (it->second <= now)
        it = kv.second.permissions.erase(it);
      else
        ++it;
    }
    for (auto it = kv.second.channels.begin();
         it != kv.second.channels.end();) {
      if (it->second.expires <= now)
        it = kv.second.channels.erase(it);
      else
        ++it;
    }
  }
  for (auto& k : dead) dropAllocation(k);
  for (auto it = g_nonces.begin(); it != g_nonces.end();) {
    if (it->second <= now)
      it = g_nonces.erase(it);
    else
      ++it;
  }
}

static void closeTcpClient(int fd) {
  dropAllocation("tcp:" + std::to_string(fd));
  g_tcpClients.erase(fd);
  close(fd);
}

// Pull whole STUN messages and channel frames out of a TCP stream.
static void drainTcpBuffer(int fd) {
  auto it = g_tcpClients.find(fd);
  if (it == g_tcpClients.end()) return;
  Client client;
  client.tcp = true;
  client.fd = fd;
  client.addr = it->second.addr;
  while (true) {
    std::string& buf = it->second.in;
    if (buf.size() < 4) return;
    unsigned char first = static_cast<unsigned char>(buf[0]);
    size_t frameLen = 0;
    if ((first & 0xc0) == 0x40) {
      size_t len = get16(buf, 2);
      frameLen = 4 + ((len + 3) & ~3u);
    } else if ((first & 0xc0) == 0) {
      if (buf.size() < 20) return;
      frameLen = 20 + get16(buf, 2);
    } else {
      closeTcpClient(fd);
      return;
    }
    if (frameLen > 128 * 1024) {
      closeTcpClient(fd);
      return;
    }
    if (buf.size() < frameLen) return;
    std::string frame = buf.substr(0, frameLen);
    buf.erase(0, frameLen);
    handleMessage(client, frame);
    // handleMessage may have dropped this client via a slow reader.
    it = g_tcpClients.find(fd);
    if (it == g_tcpClients.end()) return;
  }
}

static void usage() {
  std::cerr
      << "hacko-turn [--port 3478] [--listen 0.0.0.0] [--realm hacko]\n"
      << "  [--secret SECRET] [--external-ip IP]\n"
      << "  [--relay-min 49152] [--relay-max 65535]\n"
      << "  [--user name:password] [--allow-anonymous]\n"
      << "Env: HACKO_TURN_SECRET, HACKO_TURN_PORT, HACKO_TURN_LISTEN,\n"
      << "  HACKO_TURN_REALM, HACKO_TURN_EXTERNAL_IP or TURN_PUBLIC_IP,\n"
      << "  HACKO_TURN_RELAY_MIN, HACKO_TURN_RELAY_MAX,\n"
      << "  HACKO_TURN_USERNAME and HACKO_TURN_PASSWORD\n"
      << "  (or TURN_USERNAME and TURN_CREDENTIAL).\n";
}

int main(int argc, char** argv) {
  g_cfg.listenIp = envOr("HACKO_TURN_LISTEN", nullptr, g_cfg.listenIp);
  g_cfg.realm = envOr("HACKO_TURN_REALM", nullptr, g_cfg.realm);
  g_cfg.secret = envOr("HACKO_TURN_SECRET", "TURN_SECRET", "");
  g_cfg.externalIp = envOr("HACKO_TURN_EXTERNAL_IP", "TURN_PUBLIC_IP", "");
  parseInt(envOr("HACKO_TURN_PORT", "TURN_PORT", ""), g_cfg.port);
  parseInt(envOr("HACKO_TURN_RELAY_MIN", nullptr, ""), g_cfg.relayMin);
  parseInt(envOr("HACKO_TURN_RELAY_MAX", nullptr, ""), g_cfg.relayMax);
  if (envOr("HACKO_TURN_ALLOW_ANONYMOUS", nullptr, "") == "1")
    g_cfg.allowAnonymous = true;
  std::string staticUser =
      envOr("HACKO_TURN_USERNAME", "TURN_USERNAME", "");
  std::string staticPass =
      envOr("HACKO_TURN_PASSWORD", "TURN_CREDENTIAL", "");
  if (!staticUser.empty() && !staticPass.empty())
    g_cfg.users[staticUser] = staticPass;

  for (int i = 1; i < argc; i++) {
    std::string arg = argv[i];
    auto next = [&](std::string& out) {
      if (i + 1 < argc) out = argv[++i];
    };
    std::string val;
    if (arg == "--help" || arg == "-h") {
      usage();
      return 0;
    } else if (arg == "--port") {
      next(val);
      parseInt(val, g_cfg.port);
    } else if (arg == "--listen") {
      next(g_cfg.listenIp);
    } else if (arg == "--realm") {
      next(g_cfg.realm);
    } else if (arg == "--secret") {
      next(g_cfg.secret);
    } else if (arg == "--external-ip") {
      next(g_cfg.externalIp);
    } else if (arg == "--relay-min") {
      next(val);
      parseInt(val, g_cfg.relayMin);
    } else if (arg == "--relay-max") {
      next(val);
      parseInt(val, g_cfg.relayMax);
    } else if (arg == "--max-allocations") {
      next(val);
      parseInt(val, g_cfg.maxAllocations);
    } else if (arg == "--user") {
      next(val);
      size_t colon = val.find(':');
      if (colon != std::string::npos && colon > 0)
        g_cfg.users[val.substr(0, colon)] = val.substr(colon + 1);
    } else if (arg == "--allow-anonymous") {
      g_cfg.allowAnonymous = true;
    } else {
      std::cerr << "hacko-turn unknown option " << arg << "\n";
      usage();
      return 1;
    }
  }

  if (g_cfg.port < 1 || g_cfg.port > 65535 || g_cfg.relayMin < 1 ||
      g_cfg.relayMax > 65535 || g_cfg.relayMin > g_cfg.relayMax) {
    std::cerr << "hacko-turn bad port or relay range\n";
    return 1;
  }
  in_addr check{};
  if (inet_pton(AF_INET, g_cfg.listenIp.c_str(), &check) != 1) {
    std::cerr << "hacko-turn listen address must be IPv4\n";
    return 1;
  }
  if (!g_cfg.externalIp.empty() &&
      inet_pton(AF_INET, g_cfg.externalIp.c_str(), &check) != 1) {
    std::cerr << "hacko-turn external ip must be IPv4\n";
    return 1;
  }
  if (g_cfg.secret.empty() && g_cfg.users.empty() && !g_cfg.allowAnonymous) {
    std::cerr << "hacko-turn set HACKO_TURN_SECRET first. "
                 "Make one with openssl rand -hex 32\n";
    return 1;
  }

  std::signal(SIGINT, onSignal);
  std::signal(SIGTERM, onSignal);
  std::signal(SIGPIPE, SIG_IGN);

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(g_cfg.port));
  inet_pton(AF_INET, g_cfg.listenIp.c_str(), &addr.sin_addr);

  g_udpFd = socket(AF_INET, SOCK_DGRAM, 0);
  g_tcpFd = socket(AF_INET, SOCK_STREAM, 0);
  if (g_udpFd < 0 || g_tcpFd < 0) {
    std::perror("hacko-turn socket");
    return 1;
  }
  int one = 1;
  setsockopt(g_tcpFd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (bind(g_udpFd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
      bind(g_tcpFd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
      listen(g_tcpFd, 64) < 0) {
    std::perror("hacko-turn bind");
    return 1;
  }
  setNonBlocking(g_udpFd);
  setNonBlocking(g_tcpFd);

  std::cerr << "hacko-turn listening on " << g_cfg.listenIp << ":"
            << g_cfg.port << " udp/tcp realm " << g_cfg.realm << " relay "
            << g_cfg.relayMin << "-" << g_cfg.relayMax;
  if (!g_cfg.externalIp.empty())
    std::cerr << " external " << g_cfg.externalIp;
  std::cerr << "\n";

  std::vector<char> buf(65536);
  while (!g_stop) {
    std::vector<pollfd> fds;
    fds.push_back({g_udpFd, POLLIN, 0});
    fds.push_back({g_tcpFd, POLLIN, 0});
    for (auto& kv : g_tcpClients) {
      short events = POLLIN;
      if (!kv.second.out.empty()) events |= POLLOUT;
      fds.push_back({kv.first, events, 0});
    }
    for (auto& kv : g_relayOwner) fds.push_back({kv.first, POLLIN, 0});

    int ready = poll(fds.data(), fds.size(), 1000);
    if (ready < 0) {
      if (errno == EINTR) continue;
      std::perror("hacko-turn poll");
      break;
    }
    sweep();
    if (ready == 0) continue;

    for (auto& p : fds) {
      if (!p.revents) continue;
      if (p.fd == g_udpFd && (p.revents & POLLIN)) {
        for (int i = 0; i < 64; i++) {
          sockaddr_in from{};
          socklen_t flen = sizeof(from);
          ssize_t n = recvfrom(g_udpFd, buf.data(), buf.size(), 0,
                               reinterpret_cast<sockaddr*>(&from), &flen);
          if (n < 0) break;
          Client client;
          client.tcp = false;
          client.addr = from;
          handleMessage(client, std::string(buf.data(), static_cast<size_t>(n)));
        }
      } else if (p.fd == g_tcpFd && (p.revents & POLLIN)) {
        for (int i = 0; i < 16; i++) {
          sockaddr_in from{};
          socklen_t flen = sizeof(from);
          int fd = accept(g_tcpFd, reinterpret_cast<sockaddr*>(&from), &flen);
          if (fd < 0) break;
          setNonBlocking(fd);
          TcpClient tc;
          tc.addr = from;
          g_tcpClients[fd] = std::move(tc);
        }
      } else if (g_tcpClients.count(p.fd)) {
        bool dead = false;
        if (p.revents & (POLLERR | POLLHUP)) dead = true;
        if (!dead && (p.revents & POLLIN)) {
          char chunk[16384];
          ssize_t n = recv(p.fd, chunk, sizeof(chunk), 0);
          if (n <= 0) {
            dead = true;
          } else {
            g_tcpClients[p.fd].in.append(chunk, static_cast<size_t>(n));
            if (g_tcpClients[p.fd].in.size() > 256 * 1024)
              dead = true;
            else
              drainTcpBuffer(p.fd);
          }
        }
        if (!dead && g_tcpClients.count(p.fd) &&
            !g_tcpClients[p.fd].out.empty()) {
          std::string& out = g_tcpClients[p.fd].out;
          ssize_t n = send(p.fd, out.data(), out.size(), MSG_NOSIGNAL);
          if (n > 0) out.erase(0, static_cast<size_t>(n));
          else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
            dead = true;
        }
        if (dead && g_tcpClients.count(p.fd)) closeTcpClient(p.fd);
      } else if (g_relayOwner.count(p.fd) && (p.revents & POLLIN)) {
        handleRelayData(p.fd);
      }
    }
    // Flush anything queued while handling this round.
    std::vector<int> deadTcp;
    for (auto& kv : g_tcpClients) {
      if (kv.second.out.empty()) continue;
      ssize_t n = send(kv.first, kv.second.out.data(),
                       kv.second.out.size(), MSG_NOSIGNAL);
      if (n > 0) kv.second.out.erase(0, static_cast<size_t>(n));
      else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
        deadTcp.push_back(kv.first);
    }
    for (int fd : deadTcp)
      if (g_tcpClients.count(fd)) closeTcpClient(fd);
  }
  return 0;
}
