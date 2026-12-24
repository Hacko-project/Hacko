// Hacko TURN server. Our own STUN and TURN over UDP and TCP, IPv4 relay.
// Build: make hacko-turn
//
// Supports binding, allocate, refresh, create permission, channel bind,
// send and data indications, channel data, long term credentials and
// time limited credentials tied to a signed in Hacko user:
//   username = expiryUnix:userid
//   password = base64(HMAC-SHA1(secret, username))
// No outside STUN or TURN service is used. No TLS, no IPv6 relay, and
// no TCP relay to peers. TURN over TCP still relays UDP to the peer.
// Allocation control routes through Swarm Shield: blocked addresses
// get no relay, TURN abuse is reported to it, reputation blocks
// gossip across servers. Media relay stays here for speed. If Swarm
// Shield is down, TURN fails open on auth and quotas, never open relay.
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
#include <netdb.h>
#include <atomic>
#include <thread>
#include <set>
#include <mutex>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <chrono>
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
  int relayMax = 49451;
  int maxAllocations = 300;
  int maxPerUser = 12;
  int maxPerIp = 24;
  int maxTcpClients = 128;
  int maxTcpPerIp = 16;
  int requestsPerMinute = 600;
  int relayBytesPerSec = 3000000;  // about 24 Mbit/s per allocation
  int relayPacketsPerSec = 2000;
  bool allowPrivatePeers = false;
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
  if (len > 8192) return false;
  while (off + 4 <= end) {
    uint16_t t = get16(raw, off);
    uint16_t alen = get16(raw, off + 2);
    if (off + 4 + alen > end) return false;
    Attribute a;
    a.type = t;
    a.value = raw.substr(off + 4, alen);
    a.offset = off;
    msg.attrs.push_back(std::move(a));
    if (msg.attrs.size() > 64) return false;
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
  std::string quotaUser;
  std::string key;  // long term key
  double byteTokens = 0;
  double packetTokens = 0;
  std::chrono::steady_clock::time_point lastRefill;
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
  std::time_t lastSeen = 0;
};
struct RateWindow {
  std::time_t start = 0;
  int count = 0;
};

static int g_udpFd = -1;
static int g_tcpFd = -1;
static std::map<std::string, Allocation> g_allocs;   // client key
static std::map<int, std::string> g_relayOwner;      // relay fd -> client key
static std::map<int, TcpClient> g_tcpClients;
static std::map<uint32_t, RateWindow> g_requestRates;
static std::string g_nonceKey;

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

static std::string nonceMac(const std::string& body) {
  std::string mac = hmacSha1(g_nonceKey, body);
  static const char* d = "0123456789abcdef";
  std::string out;
  for (size_t i = 0; i < mac.size() && out.size() < 32; i++) {
    unsigned char c = static_cast<unsigned char>(mac[i]);
    out += d[c >> 4];
    out += d[c & 15];
  }
  return out;
}
// Stateless nonce: expiry.random.mac. No nonce table to fill up.
static std::string newNonce() {
  std::string body = std::to_string(std::time(nullptr) + NONCE_LIFETIME) +
                     "." + randomHex(8);
  return body + "." + nonceMac(body);
}
static bool validNonce(const std::string& nonce) {
  size_t first = nonce.find('.');
  size_t last = nonce.rfind('.');
  if (first == std::string::npos || last == first) return false;
  std::string expiryText = nonce.substr(0, first);
  if (expiryText.empty() || expiryText.size() > 12) return false;
  for (char c : expiryText)
    if (c < '0' || c > '9') return false;
  long long expiry = std::strtoll(expiryText.c_str(), nullptr, 10);
  std::time_t now = std::time(nullptr);
  if (expiry <= now || expiry > now + NONCE_LIFETIME + 60) return false;
  return constEqual(nonceMac(nonce.substr(0, last)), nonce.substr(last + 1));
}
static bool allowRequest(const Client& client) {
  if (g_cfg.requestsPerMinute <= 0) return true;
  uint32_t ip = ntohl(client.addr.sin_addr.s_addr);
  std::time_t now = std::time(nullptr);
  auto it = g_requestRates.find(ip);
  if (it == g_requestRates.end()) {
    if (g_requestRates.size() >= 10000) return false;
    g_requestRates[ip] = {now, 1};
    return true;
  }
  if (now - it->second.start >= 60) {
    it->second = {now, 1};
    return true;
  }
  return ++it->second.count <= g_cfg.requestsPerMinute;
}
static bool isPrivateOrReserved(uint32_t ip) {
  uint32_t a = ip >> 24, b = (ip >> 16) & 255;
  if (a == 0 || a == 10 || a == 127 || a >= 224) return true;
  if (a == 100 && b >= 64 && b <= 127) return true;      // CGNAT
  if (a == 169 && b == 254) return true;                 // link local
  if (a == 172 && b >= 16 && b <= 31) return true;
  if (a == 192 && (b == 0 || b == 168)) return true;
  if (a == 198 && (b == 18 || b == 19 || b == 51)) return true;
  if (a == 203 && b == 0) return true;
  return false;
}
static bool peerAllowed(const sockaddr_in& peer) {
  uint16_t port = ntohs(peer.sin_port);
  uint32_t ip = ntohl(peer.sin_addr.s_addr);
  if (port == 0 || ip == 0 || ip == 0xffffffffu) return false;
  if (!g_cfg.allowPrivatePeers && isPrivateOrReserved(ip)) return false;
  if (!g_cfg.allowPrivatePeers) {
    // Do not relay back into this server's control or relay ports.
    in_addr ext{};
    if (!g_cfg.externalIp.empty() &&
        inet_pton(AF_INET, g_cfg.externalIp.c_str(), &ext) == 1 &&
        ip == ntohl(ext.s_addr) &&
        (port == g_cfg.port ||
         (port >= g_cfg.relayMin && port <= g_cfg.relayMax)))
      return false;
  }
  return true;
}
static bool consumeRelay(Allocation& a, size_t bytes) {
  auto now = std::chrono::steady_clock::now();
  double elapsed =
      std::chrono::duration<double>(now - a.lastRefill).count();
  if (elapsed > 0) {
    a.byteTokens = std::min<double>(
        g_cfg.relayBytesPerSec,
        a.byteTokens + elapsed * g_cfg.relayBytesPerSec);
    a.packetTokens = std::min<double>(
        g_cfg.relayPacketsPerSec,
        a.packetTokens + elapsed * g_cfg.relayPacketsPerSec);
    a.lastRefill = now;
  }
  if (g_cfg.relayBytesPerSec > 0 &&
      a.byteTokens < static_cast<double>(bytes))
    return false;
  if (g_cfg.relayPacketsPerSec > 0 && a.packetTokens < 1) return false;
  a.byteTokens -= static_cast<double>(bytes);
  a.packetTokens -= 1;
  return true;
}


// ---------- Swarm Shield client ----------
// Same env as Hacko. Polls the blocked list, reports TURN abuse.
// Down service: empty block list, built in auth and quotas only.
static std::mutex g_shieldMutex;
static std::set<std::string> g_shieldBlocked;
static std::map<std::string, long long> g_shieldReportAt;
static std::atomic<int> g_shieldInFlight{0};
static bool shieldOn() {
  return envOr("HACKO_SWARM_SHIELD", nullptr, "") == "1" ||
         !envOr("HACKO_SWARM_SHIELD_URL", nullptr, "").empty();
}
static std::string clientIpText(const Client& client) {
  char buf[INET_ADDRSTRLEN] = {0};
  inet_ntop(AF_INET, &client.addr.sin_addr, buf, sizeof(buf));
  return buf;
}
static bool shieldBlocked(const Client& client) {
  if (!shieldOn()) return false;
  std::lock_guard<std::mutex> lock(g_shieldMutex);
  return g_shieldBlocked.count(clientIpText(client)) > 0;
}
static bool shieldHttp(const std::string& method, const std::string& path,
                       const std::string& body, std::string& out) {
  std::string host = envOr("HACKO_SWARM_SHIELD_HOST", nullptr, "127.0.0.1");
  int port = 8080;
  std::string url = envOr("HACKO_SWARM_SHIELD_URL", nullptr, "");
  if (!url.empty()) {
    std::string rest = url;
    size_t scheme = rest.find("://");
    if (scheme != std::string::npos) {
      if (rest.substr(0, scheme) != "http") return false;
      rest = rest.substr(scheme + 3);
    }
    size_t slash = rest.find('/');
    std::string hostPort = rest.substr(0, slash);
    size_t colon = hostPort.rfind(':');
    if (colon != std::string::npos) {
      host = hostPort.substr(0, colon);
      port = std::atoi(hostPort.substr(colon + 1).c_str());
    } else host = hostPort;
  } else {
    std::string p = envOr("HACKO_SWARM_SHIELD_PORT", nullptr, "");
    if (!p.empty()) port = std::atoi(p.c_str());
  }
  if (host.empty() || port < 1 || port > 65535) return false;
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints,
                  &res) != 0 || !res)
    return false;
  int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd < 0) { freeaddrinfo(res); return false; }
  timeval tv{2, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  bool ok = connect(fd, res->ai_addr, res->ai_addrlen) == 0;
  freeaddrinfo(res);
  if (!ok) { close(fd); return false; }
  std::string secret = envOr("HACKO_SHIELD_SECRET",
                             "HACKO_SWARM_SHIELD_SECRET", "");
  std::string req = method + " " + path + " HTTP/1.1\r\nHost: " + host +
      "\r\nContent-Type: application/json\r\nConnection: close\r\n";
  if (!secret.empty())
    req += "X-Hacko-Shield-Secret: " + secret + "\r\n";
  if (!body.empty())
    req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  req += "\r\n" + body;
  size_t sent = 0;
  while (sent < req.size()) {
    ssize_t n = send(fd, req.data() + sent, req.size() - sent, 0);
    if (n <= 0) { close(fd); return false; }
    sent += static_cast<size_t>(n);
  }
  std::string resp;
  char buf[4096];
  ssize_t n;
  while ((n = recv(fd, buf, sizeof(buf), 0)) > 0) {
    resp.append(buf, static_cast<size_t>(n));
    if (resp.size() > 262144) break;
  }
  close(fd);
  if (resp.find(" 200 ") == std::string::npos &&
      resp.rfind("HTTP/1.1 200", 0) != 0 &&
      resp.rfind("HTTP/1.0 200", 0) != 0)
    return false;
  size_t split = resp.find("\r\n\r\n");
  out = split == std::string::npos ? "" : resp.substr(split + 4);
  return true;
}
static void shieldPollBlocked() {
  if (!shieldOn()) return;
  std::string out;
  std::set<std::string> blocked;
  if (shieldHttp("GET", "/api/hacko/blocked", "", out)) {
    // Pull quoted IPv4 strings out of {"blocked":[...]}.
    for (size_t i = 0; i < out.size(); i++) {
      if (out[i] != '"') continue;
      size_t j = out.find('"', i + 1);
      if (j == std::string::npos) break;
      std::string v = out.substr(i + 1, j - i - 1);
      in_addr a{};
      if (inet_pton(AF_INET, v.c_str(), &a) == 1) blocked.insert(v);
      i = j;
    }
    std::lock_guard<std::mutex> lock(g_shieldMutex);
    g_shieldBlocked = blocked;
  } else {
    std::lock_guard<std::mutex> lock(g_shieldMutex);
    g_shieldBlocked.clear();
  }
}
static void shieldAbuse(const Client& client, const std::string& kind) {
  if (!shieldOn() || g_shieldInFlight >= 16) return;
  std::string ip = clientIpText(client);
  long long now = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
  {
    std::lock_guard<std::mutex> lock(g_shieldMutex);
    std::string key = ip + "|" + kind;
    if (now - g_shieldReportAt[key] < 200) return;
    g_shieldReportAt[key] = now;
    if (g_shieldReportAt.size() > 10000) g_shieldReportAt.clear();
  }
  g_shieldInFlight++;
  std::thread([ip, kind]() {
    std::string out;
    shieldHttp("POST", "/api/hacko/abuse",
               "{\"ip\":\"" + ip + "\",\"kind\":\"" + kind +
                   "\",\"weight\":1}",
               out);
    shieldPollBlocked();
    g_shieldInFlight--;
  }).detach();
}
static void startShieldClient() {
  if (!shieldOn()) return;
  std::thread([]() {
    while (!g_stop) {
      shieldPollBlocked();
      for (int i = 0; i < 20 && !g_stop; i++)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }).detach();
  std::cerr << "hacko-turn Swarm Shield protection on\n";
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

struct Auth {
  std::string username;
  std::string quotaUser;
  std::string key;
  long long credentialExpiry = 0;  // REST only, 0 for static users
  bool missing = false;  // no credentials at all, normal challenge
};
// Returns 0 ok, else an error code to send back as a challenge.
static int checkAuth(const Message& msg, Auth& auth) {
  const Attribute* user = msg.find(A_USERNAME);
  const Attribute* realm = msg.find(A_REALM);
  const Attribute* nonce = msg.find(A_NONCE);
  const Attribute* mi = msg.find(A_INTEGRITY);
  if (!user || !mi) { auth.missing = true; return 401; }
  auth.username = user->value;
  auth.quotaUser = auth.username;
  auth.credentialExpiry = 0;
  if (auth.username.empty() || auth.username.size() > 512) return 401;
  if (!realm || realm->value != g_cfg.realm) return 401;
  if (!nonce || !validNonce(nonce->value)) return 438;

  std::string password;
  auto uit = g_cfg.users.find(auth.username);
  if (uit != g_cfg.users.end()) {
    password = uit->second;
  } else if (!g_cfg.secret.empty()) {
    // Time limited credential for one signed in Hacko user:
    // expiryUnix:userid, password is base64 HMAC of the username.
    size_t colon = auth.username.find(':');
    std::string head = auth.username.substr(0, colon);
    bool digits = !head.empty() && head.size() <= 12;
    for (char c : head)
      if (c < '0' || c > '9') digits = false;
    if (!digits || colon == std::string::npos ||
        colon + 1 >= auth.username.size())
      return 401;
    auth.credentialExpiry = std::strtoll(head.c_str(), nullptr, 10);
    if (auth.credentialExpiry <=
        static_cast<long long>(std::time(nullptr)))
      return 401;
    auth.quotaUser = auth.username.substr(colon + 1);
    password = b64Encode(hmacSha1(g_cfg.secret, auth.username));
  } else {
    return 401;
  }
  auth.key = md5(auth.username + ":" + g_cfg.realm + ":" + password);
  if (!verifyIntegrity(msg, auth.key)) return 401;
  return 0;
}
static int cappedLifetime(int want, const Auth& auth) {
  int lifetime = std::min(want, MAX_LIFETIME);
  if (auth.credentialExpiry > 0) {
    long long left = auth.credentialExpiry - std::time(nullptr);
    if (left < lifetime) lifetime = static_cast<int>(std::max<long long>(left, 0));
  }
  return lifetime;
}
static bool rejectUnknownAttrs(const Client& client, const Message& msg,
                               const std::string& key) {
  static const uint16_t known[] = {
      A_USERNAME, A_INTEGRITY, A_CHANNEL, A_LIFETIME, A_XOR_PEER, A_DATA,
      A_REALM, A_NONCE, A_REQ_FAMILY, A_REQ_TRANSPORT, 0x001a, 0x0024,
      0x0025, 0x8022, 0x8028};
  std::string unknown;
  for (auto& a : msg.attrs) {
    if (a.type >= 0x8000) continue;
    bool ok = false;
    for (uint16_t k : known)
      if (a.type == k) ok = true;
    if (!ok) put16(unknown, a.type);
  }
  if (unknown.empty()) return false;
  while (unknown.size() % 4) unknown += '\0';
  std::string val;
  put32(val, (4u << 8) | 20u);
  val += "Unknown Attribute";
  std::string attrs = attrBytes(A_ERROR, val);
  attrs += attrBytes(0x000a, unknown);
  sendToClient(client,
               buildMessage(msg.method, C_ERROR, msg.txn, attrs, key));
  return true;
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
  if (shieldBlocked(client)) {
    sendError(client, msg, 403, "Forbidden", false);
    return;
  }
  Auth authInfo;
  int auth = checkAuth(msg, authInfo);
  if (auth) {
    if (!authInfo.missing && auth == 401)
      shieldAbuse(client, "turn-bad-credential");
    sendError(client, msg, auth,
              auth == 438 ? "Stale Nonce" : "Unauthorized", true);
    return;
  }
  const std::string& username = authInfo.username;
  const std::string& key = authInfo.key;
  if (rejectUnknownAttrs(client, msg, key)) return;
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
  lifetime = cappedLifetime(lifetime, authInfo);
  if (lifetime <= 0) {
    sendError(client, msg, 401, "Unauthorized", true);
    return;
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
  int userCount = 0, ipCount = 0;
  for (auto& kv : g_allocs) {
    if (kv.second.quotaUser == authInfo.quotaUser) userCount++;
    if (kv.second.client.addr.sin_addr.s_addr ==
        client.addr.sin_addr.s_addr)
      ipCount++;
  }
  if (static_cast<int>(g_allocs.size()) >= g_cfg.maxAllocations ||
      (g_cfg.maxPerUser > 0 && userCount >= g_cfg.maxPerUser) ||
      (g_cfg.maxPerIp > 0 && ipCount >= g_cfg.maxPerIp)) {
    shieldAbuse(client, "turn-quota");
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
  a.quotaUser = authInfo.quotaUser;
  a.key = key;
  a.byteTokens = g_cfg.relayBytesPerSec;
  a.packetTokens = g_cfg.relayPacketsPerSec;
  a.lastRefill = std::chrono::steady_clock::now();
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
                                    Auth& authInfo) {
  if (shieldBlocked(client)) {
    sendError(client, msg, 403, "Forbidden", false);
    return nullptr;
  }
  int auth = checkAuth(msg, authInfo);
  if (auth) {
    if (!authInfo.missing && auth == 401)
      shieldAbuse(client, "turn-bad-credential");
    sendError(client, msg, auth,
              auth == 438 ? "Stale Nonce" : "Unauthorized", true);
    return nullptr;
  }
  if (rejectUnknownAttrs(client, msg, authInfo.key)) return nullptr;
  auto it = g_allocs.find(client.key());
  if (it == g_allocs.end() || it->second.username != authInfo.username ||
      it->second.expires <= std::time(nullptr)) {
    if (it != g_allocs.end() && it->second.expires <= std::time(nullptr))
      dropAllocation(client.key());
    sendError(client, msg, 437, "Allocation Mismatch", false, authInfo.key);
    return nullptr;
  }
  return &it->second;
}

static void handleRefresh(const Client& client, const Message& msg) {
  Auth authInfo;
  Allocation* a = authedAllocation(client, msg, authInfo);
  const std::string& key = authInfo.key;
  if (!a) return;
  int lifetime = DEFAULT_LIFETIME;
  const Attribute* life = msg.find(A_LIFETIME);
  if (life && life->value.size() == 4) {
    uint32_t want = get32(life->value, 0);
    lifetime = static_cast<int>(
        std::min<uint32_t>(want, static_cast<uint32_t>(MAX_LIFETIME)));
  }
  if (lifetime > 0) lifetime = cappedLifetime(lifetime, authInfo);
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
  Auth authInfo;
  Allocation* a = authedAllocation(client, msg, authInfo);
  const std::string& key = authInfo.key;
  if (!a) return;
  auto peers = msg.findAll(A_XOR_PEER);
  if (peers.empty()) {
    sendError(client, msg, 400, "Bad Request", false, key);
    return;
  }
  if (peers.size() > 16) {
    sendError(client, msg, 400, "Bad Request", false, key);
    return;
  }
  std::vector<sockaddr_in> checked;
  for (auto* p : peers) {
    sockaddr_in peer{};
    if (!readXorAddr(p->value, peer)) {
      sendError(client, msg, 400, "Bad Request", false, key);
      return;
    }
    if (!peerAllowed(peer)) {
      sendError(client, msg, 403, "Forbidden", false, key);
      return;
    }
    checked.push_back(peer);
  }
  std::time_t until = std::time(nullptr) + PERMISSION_LIFETIME;
  for (auto& peer : checked)
    a->permissions[ntohl(peer.sin_addr.s_addr)] = until;
  sendToClient(client,
               buildMessage(msg.method, C_SUCCESS, msg.txn, "", key));
}

static void handleChannelBind(const Client& client, const Message& msg) {
  Auth authInfo;
  Allocation* a = authedAllocation(client, msg, authInfo);
  const std::string& key = authInfo.key;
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
  if (!peerAllowed(peer)) {
    sendError(client, msg, 403, "Forbidden", false, key);
    return;
  }
  if (a->channels.size() >= 64 &&
      a->channels.find(number) == a->channels.end()) {
    shieldAbuse(client, "turn-quota");
    sendError(client, msg, 486, "Allocation Quota Reached", false, key);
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
  if (it->second.expires <= std::time(nullptr) || shieldBlocked(client) ||
      !peerAllowed(peer) || !hasPermission(it->second, peer))
    return;
  if (!consumeRelay(it->second, data->value.size())) {
    shieldAbuse(client, "turn-relay-flood");
    return;
  }
  sendUdp(it->second.relayFd, peer, data->value);
}

static void handleChannelData(const Client& client, uint16_t number,
                              const std::string& data) {
  auto it = g_allocs.find(client.key());
  if (it == g_allocs.end()) return;
  auto ch = it->second.channels.find(number);
  if (it->second.expires <= std::time(nullptr) || shieldBlocked(client) ||
      ch == it->second.channels.end() ||
      ch->second.expires <= std::time(nullptr) ||
      !peerAllowed(ch->second.peer))
    return;
  if (!consumeRelay(it->second, data.size())) {
    shieldAbuse(client, "turn-relay-flood");
    return;
  }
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
  if (!allowRequest(client)) {
    shieldAbuse(client, "turn-request-flood");
    return;
  }
  switch (msg.method) {
    case M_BINDING: {
      if (shieldBlocked(client)) break;
      std::string attrs;
      attrs += addrAttr(A_XOR_MAPPED, ntohl(client.addr.sin_addr.s_addr),
                        ntohs(client.addr.sin_port), true);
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

static bool handleRelayData(int relayFd) {
  auto owner = g_relayOwner.find(relayFd);
  if (owner == g_relayOwner.end()) return false;
  auto ait = g_allocs.find(owner->second);
  if (ait == g_allocs.end()) return false;
  Allocation& a = ait->second;
  std::vector<char> buf(65536);
  sockaddr_in peer{};
  socklen_t plen = sizeof(peer);
  ssize_t n = recvfrom(relayFd, buf.data(), buf.size(), 0,
                       reinterpret_cast<sockaddr*>(&peer), &plen);
  if (n < 0) return false;
  if (a.expires <= std::time(nullptr) || shieldBlocked(a.client) ||
      !peerAllowed(peer) || !hasPermission(a, peer))
    return true;
  if (!consumeRelay(a, static_cast<size_t>(n))) {
    shieldAbuse(a.client, "turn-relay-flood");
    return true;
  }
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
      return true;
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
  return true;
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
  for (auto it = g_requestRates.begin(); it != g_requestRates.end();) {
    if (now - it->second.start >= 120)
      it = g_requestRates.erase(it);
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
      << "  [--external-ip IP] [--relay-min 49152] [--relay-max 49451]\n"
      << "Secret comes from env only, never the command line:\n"
      << "  TURN_PUBLIC_IP=YOUR_PUBLIC_IP HACKO_TURN_SECRET=... ./hacko-turn\n"
      << "Env: HACKO_TURN_SECRET, TURN_PUBLIC_IP or\n"
      << "  HACKO_TURN_EXTERNAL_IP, HACKO_TURN_PORT, HACKO_TURN_LISTEN,\n"
      << "  HACKO_TURN_REALM, HACKO_TURN_RELAY_MIN, HACKO_TURN_RELAY_MAX,\n"
      << "  HACKO_TURN_MAX_ALLOCATIONS, HACKO_TURN_MAX_PER_USER,\n"
      << "  HACKO_TURN_MAX_PER_IP, HACKO_TURN_REQUESTS_PER_MINUTE,\n"
      << "  HACKO_TURN_RELAY_BYTES_PER_SEC,\n"
      << "  HACKO_TURN_RELAY_PACKETS_PER_SEC,\n"
      << "  HACKO_TURN_ALLOW_PRIVATE_PEERS=1 for LAN only setups,\n"
      << "  HACKO_TURN_USERNAME and HACKO_TURN_PASSWORD for one static\n"
      << "  long term user. Normal Hacko calls use time limited\n"
      << "  credentials from HACKO_TURN_SECRET instead.\n";
}

int main(int argc, char** argv) {
  g_cfg.listenIp = envOr("HACKO_TURN_LISTEN", nullptr, g_cfg.listenIp);
  g_cfg.realm = envOr("HACKO_TURN_REALM", nullptr, g_cfg.realm);
  g_cfg.secret = envOr("HACKO_TURN_SECRET", nullptr, "");
  g_cfg.externalIp = envOr("TURN_PUBLIC_IP", "HACKO_TURN_EXTERNAL_IP", "");
  parseInt(envOr("HACKO_TURN_PORT", nullptr, ""), g_cfg.port);
  parseInt(envOr("HACKO_TURN_RELAY_MIN", nullptr, ""), g_cfg.relayMin);
  parseInt(envOr("HACKO_TURN_RELAY_MAX", nullptr, ""), g_cfg.relayMax);
  parseInt(envOr("HACKO_TURN_MAX_ALLOCATIONS", nullptr, ""),
           g_cfg.maxAllocations);
  parseInt(envOr("HACKO_TURN_MAX_PER_USER", nullptr, ""), g_cfg.maxPerUser);
  parseInt(envOr("HACKO_TURN_MAX_PER_IP", nullptr, ""), g_cfg.maxPerIp);
  parseInt(envOr("HACKO_TURN_REQUESTS_PER_MINUTE", nullptr, ""),
           g_cfg.requestsPerMinute);
  parseInt(envOr("HACKO_TURN_RELAY_BYTES_PER_SEC", nullptr, ""),
           g_cfg.relayBytesPerSec);
  parseInt(envOr("HACKO_TURN_RELAY_PACKETS_PER_SEC", nullptr, ""),
           g_cfg.relayPacketsPerSec);
  std::string privatePeers =
      envOr("HACKO_TURN_ALLOW_PRIVATE_PEERS", nullptr, "");
  std::string staticUser = envOr("HACKO_TURN_USERNAME", nullptr, "");
  std::string staticPass = envOr("HACKO_TURN_PASSWORD", nullptr, "");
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
    } else {
      std::cerr << "hacko-turn unknown option " << arg << "\n";
      usage();
      return 1;
    }
  }

  if (g_cfg.port < 1 || g_cfg.port > 65535 || g_cfg.relayMin < 1024 ||
      g_cfg.relayMax > 65535 || g_cfg.relayMin > g_cfg.relayMax ||
      g_cfg.maxAllocations < 1 || g_cfg.maxPerUser < 0 ||
      g_cfg.maxPerIp < 0 || g_cfg.requestsPerMinute < 0 ||
      g_cfg.relayBytesPerSec < 0 || g_cfg.relayPacketsPerSec < 0) {
    std::cerr << "hacko-turn bad port, relay range or quota\n";
    return 1;
  }
  in_addr check{};
  if (inet_pton(AF_INET, g_cfg.listenIp.c_str(), &check) != 1) {
    std::cerr << "hacko-turn listen address must be IPv4\n";
    return 1;
  }
  if (!g_cfg.externalIp.empty() &&
      inet_pton(AF_INET, g_cfg.externalIp.c_str(), &check) != 1) {
    std::cerr << "hacko-turn TURN_PUBLIC_IP must be an IPv4 address, "
                 "not a domain name\n";
    return 1;
  }
  if (g_cfg.secret.empty() && g_cfg.users.empty()) {
    std::cerr << "hacko-turn set HACKO_TURN_SECRET first. "
                 "Make one with openssl rand -hex 32\n";
    return 1;
  }
  if (g_cfg.secret.size() > 0 && g_cfg.secret.size() < 16) {
    std::cerr << "hacko-turn HACKO_TURN_SECRET is too short, "
                 "use at least 16 characters\n";
    return 1;
  }
  // A public TURN must not relay into private networks. A local or LAN
  // TURN (public IP is private or loopback) may, or calls there break.
  if (privatePeers == "1") {
    g_cfg.allowPrivatePeers = true;
  } else if (privatePeers != "0") {
    std::string advertised =
        g_cfg.externalIp.empty() ? g_cfg.listenIp : g_cfg.externalIp;
    in_addr a{};
    if (inet_pton(AF_INET, advertised.c_str(), &a) == 1 &&
        isPrivateOrReserved(ntohl(a.s_addr)))
      g_cfg.allowPrivatePeers = true;
  }
  g_nonceKey = randomHex(32);
  if (g_nonceKey.empty()) {
    std::cerr << "hacko-turn could not make a nonce key\n";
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

  startShieldClient();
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
    {
      std::vector<int> idle;
      std::time_t now = std::time(nullptr);
      for (auto& kv : g_tcpClients)
        if (now - kv.second.lastSeen > 300) idle.push_back(kv.first);
      for (int fd : idle)
        if (g_tcpClients.count(fd)) closeTcpClient(fd);
    }
    if (ready == 0) continue;

    for (auto& p : fds) {
      if (!p.revents) continue;
      if (p.fd == g_udpFd && (p.revents & POLLIN)) {
        for (int i = 0; i < 128; i++) {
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
          int sameIp = 0;
          for (auto& kv : g_tcpClients)
            if (kv.second.addr.sin_addr.s_addr == from.sin_addr.s_addr)
              sameIp++;
          if (static_cast<int>(g_tcpClients.size()) >=
                  g_cfg.maxTcpClients ||
              sameIp >= g_cfg.maxTcpPerIp) {
            close(fd);
            continue;
          }
          setNonBlocking(fd);
          TcpClient tc;
          tc.addr = from;
          tc.lastSeen = std::time(nullptr);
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
            g_tcpClients[p.fd].lastSeen = std::time(nullptr);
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
        for (int i = 0; i < 32 && handleRelayData(p.fd); i++) {
        }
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
