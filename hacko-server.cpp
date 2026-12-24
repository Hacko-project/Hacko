// Hacko server. C++17, SQLite and OpenSSL.
// Build: make
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <fcntl.h>
#include <fstream>
#include <ifaddrs.h>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "src/crypto.hpp"
#include "src/json.hpp"
#include "src/store.hpp"
#include "src/features.hpp"
#include "src/httpclient.hpp"
#include "src/oidc.hpp"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <zlib.h>

static const long long SESSION_SECONDS = 7LL * 24 * 3600;
static const size_t MAX_HEADER_BYTES = 16384;
static const size_t MAX_BODY_BYTES = 65536;
static const size_t MAX_MESSAGE_BYTES = 4000;
static const size_t MAX_UPLOAD_BODY_BYTES = 8 * 1024 * 1024;
static const size_t MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

std::string g_dataFile = "hacko.db";
static std::string g_uploadDir;
static std::string g_publicDir = "public";
static bool g_cookieSecure = false;

// Our own TURN for calls. It is on by default, no setup needed:
// Hacko starts ./hacko-turn itself and makes a shared secret for this
// run when HACKO_TURN_SECRET is not set. With no TURN_PUBLIC_IP it
// advertises this machine LAN address, so calls on this computer and
// this network get a real relay. For people outside this network set
// TURN_PUBLIC_IP=YOUR_PUBLIC_IP and open 3478 udp/tcp plus
// 49152-49451 udp. No outside STUN or TURN service is used.
// TURN on another server: set TURN_PUBLIC_IP, the same
// HACKO_TURN_SECRET there and here, and HACKO_TURN_AUTOSTART=0 here.
// HACKO_TURN_URL=turn:your-domain:3478 is optional, for a domain name.
static std::string g_turnHost;
static std::string g_turnScope = "lan";
static int g_turnPort = 3478;
static std::string g_turnSecret;
static bool g_turnReady = false;
static bool g_turnSecretGenerated = false;
static pid_t g_turnPid = -1;
static volatile sig_atomic_t g_turnStopping = 0;
static std::string turnEnv(const char* name) {
  const char* v = std::getenv(name);
  return v ? std::string(v) : std::string();
}
static bool validIpv4(const std::string& value) {
  in_addr a{};
  return inet_pton(AF_INET, value.c_str(), &a) == 1;
}
static bool turnIpPrivateOrReserved(const std::string& value) {
  in_addr a{};
  if (inet_pton(AF_INET, value.c_str(), &a) != 1) return false;
  uint32_t ip = ntohl(a.s_addr);
  uint32_t hi = ip >> 24, next = (ip >> 16) & 255;
  if (hi == 0 || hi == 10 || hi == 127 || hi >= 224) return true;
  if (hi == 100 && next >= 64 && next <= 127) return true;
  if (hi == 169 && next == 254) return true;
  if (hi == 172 && next >= 16 && next <= 31) return true;
  if (hi == 192 && (next == 0 || next == 168)) return true;
  if (hi == 198 && (next == 18 || next == 19 || next == 51)) return true;
  if (hi == 203 && next == 0) return true;
  return false;
}
static std::string detectLanIp() {
  std::string best;
  int bestRank = 99;
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0) return "127.0.0.1";
  for (ifaddrs* it = list; it; it = it->ifa_next) {
    if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
    char buf[INET_ADDRSTRLEN] = {0};
    auto* sin = reinterpret_cast<sockaddr_in*>(it->ifa_addr);
    if (!inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) continue;
    std::string ip(buf);
    if (ip.rfind("127.", 0) == 0 || ip.rfind("169.254.", 0) == 0)
      continue;
    int rank = 3;
    if (ip.rfind("192.168.", 0) == 0) rank = 0;
    else if (ip.rfind("10.", 0) == 0) rank = 1;
    else if (ip.rfind("172.", 0) == 0 &&
             turnIpPrivateOrReserved(ip)) rank = 2;
    if (rank < bestRank) { bestRank = rank; best = ip; }
  }
  freeifaddrs(list);
  return best.empty() ? "127.0.0.1" : best;
}
static std::string turnBinPath() {
  std::string env = turnEnv("HACKO_TURN_BIN");
  if (!env.empty()) return env;
  if (access("./hacko-turn", X_OK) == 0) return "./hacko-turn";
  char exe[4096];
  ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
  if (n > 0) {
    exe[n] = '\0';
    std::string dir(exe);
    size_t slash = dir.rfind('/');
    if (slash != std::string::npos) {
      std::string candidate = dir.substr(0, slash) + "/hacko-turn";
      if (access(candidate.c_str(), X_OK) == 0) return candidate;
    }
  }
  return "./hacko-turn";
}
static pid_t launchTurnChild(const std::string& bin,
                             const std::string& publicIp) {
  pid_t pid = fork();
  if (pid != 0) return pid;
  setenv("HACKO_TURN_SECRET", g_turnSecret.c_str(), 1);
  setenv("TURN_PUBLIC_IP", publicIp.c_str(), 1);
  setenv("HACKO_TURN_EXTERNAL_IP", publicIp.c_str(), 1);
  setenv("HACKO_TURN_PORT", std::to_string(g_turnPort).c_str(), 1);
  execl(bin.c_str(), bin.c_str(), static_cast<char*>(nullptr));
  _exit(127);
}
static bool turnChildAlive(pid_t pid) {
  std::this_thread::sleep_for(std::chrono::milliseconds(250));
  int status = 0;
  pid_t done = waitpid(pid, &status, WNOHANG);
  return done == 0;
}
static void monitorTurnChild(std::string bin, std::string publicIp) {
  int restarts = 0;
  while (!g_turnStopping && g_turnPid > 0) {
    int status = 0;
    pid_t done = waitpid(g_turnPid, &status, 0);
    if (done < 0 && errno == EINTR) continue;
    g_turnPid = -1;
    g_turnReady = false;
    if (g_turnStopping) return;
    if (restarts >= 10) {
      std::cerr << "Hacko TURN: hacko-turn keeps stopping. "
                   "Calls that need TURN will not connect.\n";
      return;
    }
    restarts++;
    std::cerr << "Hacko TURN: hacko-turn stopped, restarting it.\n";
    std::this_thread::sleep_for(std::chrono::seconds(2));
    if (g_turnStopping) return;
    pid_t pid = launchTurnChild(bin, publicIp);
    if (pid < 0) continue;
    if (!turnChildAlive(pid)) continue;
    g_turnPid = pid;
    g_turnReady = true;
  }
}
static void startHackoTurn() {
  std::string publicIp = turnEnv("TURN_PUBLIC_IP");
  if (publicIp.empty()) publicIp = turnEnv("HACKO_TURN_EXTERNAL_IP");
  std::string url = turnEnv("HACKO_TURN_URL");
  const char* portEnv = std::getenv("HACKO_TURN_PORT");
  if (portEnv && *portEnv) g_turnPort = std::atoi(portEnv);
  if (g_turnPort < 1 || g_turnPort > 65535) g_turnPort = 3478;
  if (!url.empty()) {
    // turn:host or turn:host:port only. Our server has no TURN TLS.
    std::string rest =
        url.rfind("turn:", 0) == 0 ? url.substr(5) : std::string();
    size_t colon = rest.rfind(':');
    std::string host = rest;
    if (colon != std::string::npos &&
        rest.find(']') == std::string::npos) {
      host = rest.substr(0, colon);
      int port = std::atoi(rest.substr(colon + 1).c_str());
      if (port >= 1 && port <= 65535) g_turnPort = port;
      else host.clear();
    }
    bool hostOk = !host.empty() && host.size() <= 253;
    for (char c : host) {
      bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '.' || c == '-' ||
                c == '[' || c == ']' || c == ':';
      if (!ok) hostOk = false;
    }
    if (hostOk) {
      g_turnHost = host;
      g_turnScope = (validIpv4(host) && turnIpPrivateOrReserved(host)) ||
          host == "localhost" ? "lan" : "public";
    }
    else
      std::cerr << "Hacko TURN: HACKO_TURN_URL must look like "
                   "turn:your-domain:3478. TURN is off.\n";
  }
  bool turnConfigBad = false;
  if (g_turnHost.empty() && !publicIp.empty()) {
    if (validIpv4(publicIp)) {
      g_turnHost = publicIp;
      g_turnScope = turnIpPrivateOrReserved(publicIp) ? "lan" : "public";
    } else {
      turnConfigBad = true;
      std::cerr << "Hacko TURN: TURN_PUBLIC_IP must be an IPv4 "
                   "address, not a domain name. TURN is off.\n";
    }
  }
  bool turnExplicitHost = !g_turnHost.empty();
  if (g_turnHost.empty() && !turnConfigBad && url.empty()) {
    // No setup at all: run TURN on this machine LAN address so calls
    // here and on this network get a relay instead of no TURN server.
    publicIp = detectLanIp();
    g_turnHost = publicIp;
    g_turnScope = turnIpPrivateOrReserved(publicIp) ? "lan" : "public";
  }
  g_turnSecret = turnEnv("HACKO_TURN_SECRET");
  if (!g_turnSecret.empty() && g_turnSecret.size() < 16) {
    std::cerr << "Hacko TURN: HACKO_TURN_SECRET is too short, "
                 "use at least 16 characters. TURN is off.\n";
    g_turnSecret.clear();
    g_turnHost.clear();
  }
  if (g_turnHost.empty()) return;
  bool autostart = turnEnv("HACKO_TURN_AUTOSTART") != "0" &&
                   validIpv4(publicIp);
  if (!autostart) {
    if (turnExplicitHost && !g_turnSecret.empty()) {
      g_turnReady = true;
      std::cerr << "Hacko TURN: using hacko-turn at " << g_turnHost
                << ":" << g_turnPort << " (not auto started here).\n";
    } else {
      std::cerr << "Hacko TURN: off (HACKO_TURN_AUTOSTART=0 and no "
                   "outside TURN set).\n";
    }
    return;
  }
  std::string bin = turnBinPath();
  if (access(bin.c_str(), X_OK) != 0) {
    if (!g_turnSecret.empty()) {
      g_turnReady = true;
      std::cerr << "Hacko TURN: hacko-turn binary not found here, "
                   "using the one at " << g_turnHost << ":"
                << g_turnPort << ".\n";
    } else {
      std::cerr << "Hacko TURN: off. Build it with make hacko-turn, "
                   "then restart Hacko.\n";
    }
    return;
  }
  if (g_turnSecret.empty()) {
    g_turnSecret = randomHex(32);
    g_turnSecretGenerated = true;
  }
  pid_t pid = launchTurnChild(bin, publicIp);
  // Port taken on this machine and nobody picked that port by hand:
  // take a free one so there is still a TURN server. Call config and
  // Call check show the real port.
  for (int attempt = 0;
       (pid < 0 || !turnChildAlive(pid)) && attempt < 3 &&
       !portEnv && g_turnScope == "lan";
       attempt++) {
    g_turnPort = 20000 + (getpid() + attempt * 7919) % 20000;
    std::cerr << "Hacko TURN: port was in use, trying port "
              << g_turnPort << " instead.\n";
    pid = launchTurnChild(bin, publicIp);
  }
  if (pid < 0 || !turnChildAlive(pid)) {
    g_turnReady = false;
    std::cerr << "Hacko TURN: hacko-turn did not start, so call "
                 "config will not include TURN. Check port "
              << g_turnPort << " udp/tcp is free.\n";
    if (!g_turnSecretGenerated) {
      // A separate hacko-turn with the same secret may already run.
      g_turnReady = true;
      std::cerr << "Hacko TURN: using the hacko-turn already at "
                << g_turnHost << ":" << g_turnPort << ".\n";
    }
    return;
  }
  g_turnPid = pid;
  g_turnReady = true;
  std::cerr << "Hacko TURN: on at " << g_turnHost << ":" << g_turnPort
            << " (hacko-turn, "
            << (g_turnScope == "public" ? "public"
                                        : "this network only")
            << ").";
  if (g_turnScope == "public")
    std::cerr << " Open " << g_turnPort
              << " udp/tcp and 49152-49451 udp.\n";
  else
    std::cerr << " For people outside this network set "
                 "TURN_PUBLIC_IP and open " << g_turnPort
              << " udp/tcp and 49152-49451 udp.\n";
  std::thread(monitorTurnChild, bin, publicIp).detach();
}
static void stopHackoTurnSignal(int) {
  g_turnStopping = 1;
  if (g_turnPid > 0) kill(g_turnPid, SIGTERM);
  _exit(0);
}


static std::mutex g_logMutex;
// Audit details must never carry a usable secret. Redact values for
// secret-looking keys (magic=, token=, code=, secret=, password=,
// reset=, path=...?magic=...) before stderr and the audit ring.
static std::string redactAuditDetail(std::string detail) {
  static const char* keys[] = {"magic=", "token=", "code=", "secret=",
      "password=", "reset=", "api_token=", "refresh_token=",
      "access_token=", "id_token_hint="};
  std::string lower = detail;
  for (auto& c : lower) if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
  for (const char* key : keys) {
    size_t pos = 0;
    while ((pos = lower.find(key, pos)) != std::string::npos) {
      size_t start = pos + std::string(key).size();
      size_t end = start;
      while (end < detail.size() && detail[end] != ' ' &&
             detail[end] != '&' && detail[end] != '"' &&
             detail[end] != '\'' && detail[end] != '\n')
        end++;
      if (end > start) {
        detail.replace(start, end - start, "[redacted]");
        lower.replace(start, end - start, "[redacted]");
      }
      pos = start + 10;
    }
  }
  return detail;
}
// The 14 picker themes. The account copy lives in a __kv extra under
// theme:<userId>, same key and value shape the Node server uses, so
// a theme picked on one device or backend follows the account.
static bool validTheme(const std::string& theme) {
  static const char* names[] = {"light", "dark", "black", "contrast",
      "paper", "sand", "ocean", "mint", "rose", "midnight", "forest",
      "plum", "slate", "sunset"};
  for (const char* name : names) if (theme == name) return true;
  return false;
}
// Page colours per theme for the server-rendered SSO page, matching
// public/css/themes.css: bg, bg-soft, text, muted, border-strong,
// accent, on-accent.
static const char* const* themePageColors(const std::string& theme) {
  struct Row { const char* name; const char* colors[7]; };
  static const Row rows[] = {
      {"light", {"#ffffff", "#f4f4f5", "#18181b", "#5f5f66", "#b9b9c0",
                 "#111111", "#ffffff"}},
      {"dark", {"#161618", "#1f1f22", "#f4f4f5", "#b0b0b8", "#55555e",
                "#ffffff", "#111111"}},
      {"black", {"#000000", "#0d0d0d", "#ffffff", "#c9c9c9", "#4d4d4d",
                 "#ffffff", "#000000"}},
      {"contrast", {"#ffffff", "#eeeeee", "#000000", "#222222",
                    "#000000", "#000000", "#ffffff"}},
      {"paper", {"#fcfcfa", "#f2f2ee", "#1e1e1c", "#595954", "#b5b5ac",
                 "#2b2b28", "#ffffff"}},
      {"sand", {"#faf6ee", "#f1e9d8", "#2e281a", "#655a41", "#bfae87",
                "#7a5a14", "#ffffff"}},
      {"ocean", {"#f2f8fb", "#e2eff6", "#122e3d", "#3f6174", "#93b8cb",
                 "#0b5e84", "#ffffff"}},
      {"mint", {"#f2faf5", "#e0f2e6", "#122e1f", "#3f6450", "#8fbfa4",
                "#0b6e3c", "#ffffff"}},
      {"rose", {"#fdf4f5", "#f9e3e7", "#3d1c26", "#74434f", "#cf9aa7",
                "#a4133c", "#ffffff"}},
      {"midnight", {"#0f1626", "#16203a", "#eef3ff", "#b3c2e2",
                    "#43598a", "#7aa5ff", "#0a1224"}},
      {"forest", {"#101a13", "#18261c", "#edf7ee", "#b2ccb6",
                  "#476b50", "#7fc98a", "#0c1a0f"}},
      {"plum", {"#1b1224", "#261a36", "#f4ecfd", "#c9b3e3", "#5b4484",
                "#c39bff", "#1b0f2e"}},
      {"slate", {"#1e242b", "#28303a", "#eef3f8", "#b6c3d1", "#5a6b7a",
                 "#d7e3ee", "#141a20"}},
      {"sunset", {"#221411", "#301d18", "#fdf0e8", "#e3bda6",
                  "#75503f", "#ffb37a", "#2a1408"}},
  };
  for (const Row& row : rows)
    if (theme == row.name) return row.colors;
  return nullptr;
}
// Caller holds g_dbMutex.
static std::string kvExtraLocked(const std::string& id) {
  for (auto& extra : g_db.extras)
    if (extra.kind == "__kv" && extra.id == id) return extra.dataJson;
  return "";
}
// Caller holds g_dbMutex. Does not save.
static void setKvExtraLocked(const std::string& id,
                             const std::string& dataJson) {
  for (auto& extra : g_db.extras) {
    if (extra.kind == "__kv" && extra.id == id) {
      extra.dataJson = dataJson;
      extra.updated = nowMs();
      return;
    }
  }
  Extra extra;
  extra.id = id;
  extra.kind = "__kv";
  extra.dataJson = dataJson;
  extra.created = extra.updated = nowMs();
  g_db.extras.push_back(extra);
}
// Caller holds g_dbMutex.
static std::string themeForLocked(const std::string& userId) {
  Json parsed;
  std::string raw = kvExtraLocked("theme:" + userId);
  JsonParser parser(raw);
  if (parser.parse(parsed) && parsed.type == Json::Str &&
      validTheme(parsed.str))
    return parsed.str;
  return "";
}

// The audit ring is saved in a __kv extra under audit_log, an array
// of {ts, event, detail} capped at 200, same shape the Node server
// writes, so it survives a restart and a backend switch. The store
// also writes the ring to the audit table on every save; this copy
// covers audited actions that already saved, or never save.
static std::atomic<bool> g_auditReady{false};
static std::atomic<long long> g_auditPersistAt{0};
static void persistAuditLog() {
  if (!g_auditReady) return;
  // Coalesce: persisting the audit copy rewrites the whole
  // database. Doing that on every audit made signup and login
  // floods rewrite the DB twice per person. At most once per
  // 5 seconds; the ring in memory is always current and the
  // audit table lands on the next regular save.
  long long now = nowMs();
  long long last = g_auditPersistAt.load();
  if (now - last < 5000) return;
  if (!g_auditPersistAt.compare_exchange_strong(last, now)) return;
  Json saved = Json::array();
  {
    std::lock_guard<std::mutex> lock(g_logMutex);
    for (auto& e : g_auditRing) {
      Json entry = Json::object();
      entry.set("ts", Json::number(static_cast<double>(e.ts)));
      entry.set("event", Json::string(e.event));
      entry.set("detail", Json::string(e.detail));
      saved.arr.push_back(entry);
    }
  }
  // If the caller already holds g_dbMutex, its own save writes the
  // ring to the audit table, and the next audit after it unlocks
  // refreshes this copy with the whole ring.
  std::unique_lock<std::mutex> lock(g_dbMutex, std::try_to_lock);
  if (!lock.owns_lock()) return;
  setKvExtraLocked("audit_log", jsonStringify(saved));
  saveDbLocked();
}
// Called once after loadDb. Merges the saved audit_log copy with
// any entries the store loaded from the audit table.
static void loadAuditLog() {
  std::string raw;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    raw = kvExtraLocked("audit_log");
  }
  Json parsed;
  JsonParser parser(raw);
  if (parser.parse(parsed) && parsed.type == Json::Arr) {
    std::lock_guard<std::mutex> lock(g_logMutex);
    for (auto& item : parsed.arr) {
      if (item.type != Json::Obj) continue;
      long long ts = item.getInt("ts");
      std::string event = item.getStr("event");
      std::string detail = redactAuditDetail(item.getStr("detail"));
      if (ts <= 0 || event.empty()) continue;
      bool seen = false;
      for (auto& e : g_auditRing)
        if (e.ts == ts && e.event == event && e.detail == detail)
          seen = true;
      if (!seen) g_auditRing.push_back({ts, event, detail});
    }
    std::stable_sort(g_auditRing.begin(), g_auditRing.end(),
                     [](const AuditEvent& a, const AuditEvent& b) {
                       return a.ts < b.ts;
                     });
    while (g_auditRing.size() > 200) g_auditRing.pop_front();
  }
  g_auditReady = true;
}
static void pushAudit(const std::string& event,
                      const std::string& rawDetail) {
  std::string detail = redactAuditDetail(rawDetail);
  {
    std::lock_guard<std::mutex> lock(g_logMutex);
    std::cerr << "[hacko] " << nowSec() << " " << event << " " << detail
              << "\n";
    g_auditRing.push_back({nowMs(), event, detail});
    while (g_auditRing.size() > 200) g_auditRing.pop_front();
  }
  persistAuditLog();
}
static void audit(const std::string& event, const std::string& ip, const std::string& user) {
  std::string detail = "ip=" + ip;
  if (!user.empty()) detail += " user=" + user;
  pushAudit(event, detail);
}
static void auditDetail(const std::string& event, const std::string& rawDetail) {
  pushAudit(event, rawDetail);
}

// Validation helpers.
static std::string trim(const std::string& s) {
  size_t a = 0, b = s.size();
  while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\n' || s[a] == '\r')) a++;
  while (b > a && (s[b-1] == ' ' || s[b-1] == '\t' || s[b-1] == '\n' || s[b-1] == '\r')) b--;
  return s.substr(a, b - a);
}
static std::string toLower(std::string s) {
  for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  return s;
}
static bool hasControl(const std::string& s, bool allowNewlineTab) {
  for (unsigned char c : s) {
    if (c == 0x7f) return true;
    if (c < 0x20 && !(allowNewlineTab && (c == '\n' || c == '\t'))) return true;
  }
  return false;
}
static bool validUsername(const std::string& u) {
  if (u.size() < 2 || u.size() > 24) return false;
  for (char c : u) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.' || c == '-';
    if (!ok) return false;
  }
  static const char* reserved[] = {"hacko", "admin", "system", "root", "support"};
  for (auto* r : reserved) if (u == r) return false;
  return true;
}
static bool validDisplayName(const std::string& s) {
  return !s.empty() && s.size() <= 40 && validUtf8(s) && !hasControl(s, false);
}
static bool validEmail(const std::string& s) {
  if (s.empty()) return true;
  if (s.size() > 120 || hasControl(s, false) || !validUtf8(s)) return false;
  if (s.find(' ') != std::string::npos) return false;
  size_t at = s.find('@');
  if (at == std::string::npos || at == 0 || at + 1 >= s.size()) return false;
  if (s.find('@', at + 1) != std::string::npos) return false;
  return s.find('.', at) != std::string::npos;
}
static bool validPassword(const std::string& s) {
  return s.size() >= 8 && s.size() <= 128 && !hasControl(s, false);
}
static std::string normalizeChannelName(const std::string& raw) {
  std::string out;
  bool lastDash = false;
  for (char c : toLower(trim(raw))) {
    if (c == ' ' || c == '\t') c = '-';
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) continue;
    if (c == '-' && (out.empty() || lastDash)) continue;
    out += c;
    lastDash = (c == '-');
  }
  while (!out.empty() && out.back() == '-') out.pop_back();
  return out;
}
static bool validRoomId(const std::string& room) {
  if (room.empty() || room.size() > 80) return false;
  for (char c : room) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
    if (!ok) return false;
  }
  return true;
}
static bool validEmoji(const std::string& e) {
  if (e.size() >= 3 && e.size() <= 34 && e.front() == ':' && e.back() == ':') {
    for (size_t i = 1; i + 1 < e.size(); i++) {
      char c = e[i];
      bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                c == '_' || c == '-';
      if (!ok) return false;
    }
    return true;
  }
  static const char* allowed[] = {"😀", "😂", "🤣", "😊", "😍", "🤔", "😎", "🥳", "😴", "🤯", "😢", "😡", "👍", "👎", "👏", "🙏", "💪", "👀", "🔥", "🎉", "❤️", "💯", "✅", "❌", "⭐", "🚀", "💡", "📌", "📎", "🗓️", "☕", "🍕", "🎮", "💻", "🐛", "🛠️", "📈", "🤝", "👋", "🙌", "😅", "🫡", "🤖", "👾", "🏆", "🎯", "🧠", "⚡"};
  for (auto* a : allowed) if (e == a) return true;
  return false;
}

static bool validAvatarColor(const std::string& s) {
  if (s.empty()) return true;
  if (s.size() != 7 || s[0] != '#') return false;
  for (size_t i = 1; i < s.size(); i++) {
    char c = s[i];
    bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    if (!ok) return false;
  }
  return true;
}
static bool validTimezone(const std::string& s) {
  if (s.size() > 64) return false;
  if (!s.empty() && (s.front() == '/' || s.back() == '/')) return false;
  if (s.find("..") != std::string::npos) return false;
  for (char c : s) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '-' ||
              c == '+' || c == '.';
    if (!ok) return false;
  }
  return true;
}
static bool validStatusEmoji(const std::string& s) {
  if (s.empty()) return true;
  if (validEmoji(s)) return true;
  if (s.size() > 16 || hasControl(s, false) || !validUtf8(s)) return false;
  for (unsigned char c : s) {
    if (c < 0x80 && c != 0x23 && c != 0x2a) return false;  // no plain ASCII text
  }
  return true;
}
static bool containsId(const std::vector<std::string>& list, const std::string& id) {
  return std::find(list.begin(), list.end(), id) != list.end();
}

// Orgs. Stored in encrypted extras kv, same shape the Node server
// reads and writes: Extra id=orgs, kind=__kv, dataJson is a JSON
// array of {id,name,code,ownerId,inviteOnly,members,created}.
// Channel to org mapping is Extra id=channel_orgs, kind=__kv,
// dataJson a JSON object {channelId: orgId}; a channel with no
// mapping belongs to the default org. The default org
// (org_default) is named after the workspace and every non-bot user
// is a member of it automatically. Caller holds g_dbMutex for every
// Locked helper here. Reads never mutate the extras list, so they
// are safe inside loops over it; ensureOrgsLocked is the writer.
static const char* kDefaultOrgId = "org_default";
struct Org {
  std::string id, name, code, ownerId;
  bool inviteOnly = false;
  std::vector<std::string> members;
  long long created = 0;
};
static bool validOrgName(const std::string& name) {
  return !name.empty() && name.size() <= 60 && validUtf8(name) &&
         !hasControl(name, false);
}
static std::vector<std::string> allNonBotUserIdsLocked() {
  std::vector<std::string> out;
  for (auto& u : g_db.users)
    if (!u.bot) out.push_back(u.id);
  return out;
}
static std::string globalOwnerIdLocked() {
  for (auto& u : g_db.users)
    if (!u.bot && u.role == "owner") return u.id;
  return "";
}
// Parses the stored orgs and syncs the default org in memory: name
// follows the workspace name, members are all non-bot users, owner
// is the global owner. A missing default org is synthesised first.
// Stale member ids (deleted or bot users) are dropped.
static std::vector<Org> loadOrgsLocked() {
  std::vector<Org> orgs;
  Json parsed;
  // JsonParser keeps a reference, so the raw string must outlive it.
  std::string raw = kvExtraLocked("orgs");
  JsonParser parser(raw);
  if (parser.parse(parsed) && parsed.type == Json::Arr) {
    for (auto& item : parsed.arr) {
      if (item.type != Json::Obj) continue;
      Org org;
      org.id = item.getStr("id");
      if (org.id.empty() || org.id.size() > 80) continue;
      bool dup = false;
      for (auto& seen : orgs) if (seen.id == org.id) dup = true;
      if (dup) continue;
      org.name = item.getStr("name");
      org.code = toLower(trim(item.getStr("code")));
      org.ownerId = item.getStr("ownerId");
      org.inviteOnly = item.getBool("inviteOnly");
      org.created = item.getInt("created");
      const Json* members = item.find("members");
      if (members && members->type == Json::Arr) {
        for (auto& m : members->arr) {
          if (m.type != Json::Str || containsId(org.members, m.str))
            continue;
          const User* member = findUserLocked(m.str);
          if (member && !member->bot) org.members.push_back(m.str);
        }
      }
      if (org.code.empty()) org.code = randomHex(8);
      orgs.push_back(org);
    }
  }
  Org* def = nullptr;
  for (auto& org : orgs)
    if (org.id == kDefaultOrgId) def = &org;
  if (!def) {
    Org fresh;
    fresh.id = kDefaultOrgId;
    fresh.code = randomHex(8);
    fresh.inviteOnly = false;
    fresh.created = nowMs();
    orgs.insert(orgs.begin(), fresh);
    def = &orgs.front();
  }
  def->name = g_db.workspaceName;
  def->members = allNonBotUserIdsLocked();
  std::string ownerId = globalOwnerIdLocked();
  if (!ownerId.empty()) def->ownerId = ownerId;
  return orgs;
}
static void saveOrgsLocked(const std::vector<Org>& orgs) {
  Json arr = Json::array();
  for (auto& org : orgs) {
    Json j = Json::object();
    j.set("id", Json::string(org.id));
    j.set("name", Json::string(org.name));
    j.set("code", Json::string(org.code));
    j.set("ownerId", Json::string(org.ownerId));
    j.set("inviteOnly", Json::boolean(org.inviteOnly));
    j.set("members", strListJson(org.members));
    j.set("created", Json::number(static_cast<double>(org.created)));
    arr.arr.push_back(j);
  }
  setKvExtraLocked("orgs", jsonStringify(arr));
}
// Makes the stored orgs match loadOrgsLocked (default org present,
// synced). Returns true when the kv value changed. Does not save.
static bool ensureOrgsLocked() {
  std::string before = kvExtraLocked("orgs");
  saveOrgsLocked(loadOrgsLocked());
  return kvExtraLocked("orgs") != before;
}
static const Org* findOrgIn(const std::vector<Org>& orgs,
                            const std::string& id) {
  for (auto& org : orgs)
    if (org.id == id) return &org;
  return nullptr;
}
static bool orgHasMember(const Org& org, const std::string& userId) {
  return org.ownerId == userId || containsId(org.members, userId);
}
static bool isOrgMemberLocked(const std::string& orgId,
                              const std::string& userId) {
  if (orgId.empty() || orgId == kDefaultOrgId) {
    const User* user = findUserLocked(userId);
    return user && !user->bot;
  }
  std::vector<Org> orgs = loadOrgsLocked();
  const Org* org = findOrgIn(orgs, orgId);
  return org && orgHasMember(*org, userId);
}
static std::map<std::string, std::string> loadChannelOrgsLocked() {
  std::map<std::string, std::string> out;
  Json parsed;
  std::string raw = kvExtraLocked("channel_orgs");
  JsonParser parser(raw);
  if (parser.parse(parsed) && parsed.type == Json::Obj) {
    for (auto& kv : parsed.obj)
      if (kv.second.type == Json::Str && !kv.second.str.empty())
        out[kv.first] = kv.second.str;
  }
  return out;
}
static void saveChannelOrgsLocked(
    const std::map<std::string, std::string>& map) {
  Json obj = Json::object();
  for (auto& kv : map) obj.set(kv.first, Json::string(kv.second));
  setKvExtraLocked("channel_orgs", jsonStringify(obj));
}
// Org a channel belongs to. No mapping, or a mapping to an org that
// no longer exists, means the default org.
static std::string channelOrgIdLocked(const std::string& channelId) {
  if (channelId.empty()) return kDefaultOrgId;
  std::map<std::string, std::string> map = loadChannelOrgsLocked();
  auto it = map.find(channelId);
  if (it == map.end() || it->second == kDefaultOrgId)
    return kDefaultOrgId;
  std::vector<Org> orgs = loadOrgsLocked();
  return findOrgIn(orgs, it->second) ? it->second
                                     : std::string(kDefaultOrgId);
}
static bool addOrgMemberLocked(const std::string& orgId,
                               const std::string& userId) {
  if (userId.empty()) return false;
  if (orgId.empty() || orgId == kDefaultOrgId) return true;
  std::vector<Org> orgs = loadOrgsLocked();
  for (auto& org : orgs) {
    if (org.id != orgId) continue;
    if (!containsId(org.members, userId)) org.members.push_back(userId);
    saveOrgsLocked(orgs);
    return true;
  }
  return false;
}
// Drops a user from every channel member list in one org. Does not
// save the database.
static void stripOrgChannelMembersLocked(const std::string& orgId,
                                         const std::string& userId) {
  std::map<std::string, std::string> map = loadChannelOrgsLocked();
  for (auto& channel : g_db.channels) {
    auto it = map.find(channel.id);
    if (it == map.end() || it->second != orgId) continue;
    channel.members.erase(
        std::remove(channel.members.begin(), channel.members.end(),
                    userId),
        channel.members.end());
  }
}
static bool shareOrgLocked(const std::string& a, const std::string& b) {
  if (a == b) return true;
  for (auto& org : loadOrgsLocked())
    if (orgHasMember(org, a) && orgHasMember(org, b)) return true;
  return false;
}
// Full org for a member (code and member list included), or the
// public open-org shape (no code, no members) when full is false.
static Json orgJsonLocked(const Org& org, const User& user, bool full) {
  Json j = Json::object();
  j.set("id", Json::string(org.id));
  j.set("name", Json::string(org.name));
  if (full) {
    j.set("code", Json::string(org.code));
    j.set("ownerId", Json::string(org.ownerId));
  }
  j.set("inviteOnly", Json::boolean(full ? org.inviteOnly : false));
  if (full) j.set("members", strListJson(org.members));
  j.set("memberCount",
        Json::number(static_cast<double>(org.members.size())));
  j.set("joined", Json::boolean(full));
  if (full) {
    j.set("isOwner", Json::boolean(org.ownerId == user.id));
    j.set("default", Json::boolean(org.id == kDefaultOrgId));
    j.set("created", Json::number(static_cast<double>(org.created)));
  }
  return j;
}

// Rate limiting and account lockout.
struct RateState {
  std::deque<long long> hits;
  int failures = 0;
  int lockLevel = 0;
  long long lockedUntil = 0;
  long long lastSeen = 0;
  double tokens = -1;
  int tokenLimit = 0;
  long long tokenLastMs = 0;
};
static std::mutex g_rateMutex;
static std::map<std::string, RateState> g_rate;
// Recent call rings by sorted user pair, expiry ms. Guarded by
// g_dbMutex at the call signal site.
static std::map<std::string, long long> g_recentCallRings;
// Cap the rate map so attacker-chosen keys (usernames, IPs, webhook
// ids) cannot grow it without bound. Caller holds g_rateMutex.
static void rateEvictLocked() {
  const size_t cap = 200000;
  if (g_rate.size() <= cap) return;
  long long now = nowSec();
  for (auto it = g_rate.begin(); it != g_rate.end();) {
    RateState& st = it->second;
    while (!st.hits.empty() && st.hits.front() <= now - 3600)
      st.hits.pop_front();
    bool idle = st.hits.empty() && st.lockedUntil <= now &&
                st.lastSeen <= now - 600;
    it = idle ? g_rate.erase(it) : std::next(it);
  }
  while (g_rate.size() > cap) {
    auto oldest = g_rate.begin();
    for (auto it = g_rate.begin(); it != g_rate.end(); ++it)
      if (it->second.lockedUntil <= now &&
          it->second.lastSeen < oldest->second.lastSeen)
        oldest = it;
    if (oldest->second.lockedUntil > now) break;
    g_rate.erase(oldest);
  }
}
// Swarm Shield protection, built into Hacko, always on, no
// setup: per user, per IP and per route token buckets, plus
// adaptive tightening driven by refusals, not legit traffic.
// 30000 real people being busy must not tighten limits.
// Tightening starts when many requests are already refused,
// the shape of a flood. Busy halves, overload quarters.
// HACKO_SHIELD_BUSY and HACKO_SHIELD_OVERLOAD are refusals
// per 10 seconds.
static long long g_shieldSecs[10] = {0};
static long long g_shieldAllowed[10] = {0};
static long long g_shieldRefused[10] = {0};
static std::string g_shieldLevel = "normal";
static std::atomic<long long> g_shieldAllowedTotal{0};
static std::atomic<long long> g_shieldRefusedTotal{0};
static std::atomic<long long> g_swarmBlockedHits{0};
static std::map<std::string, long long> g_shieldRefusedByKind;
static thread_local std::string g_requestIp;
static thread_local bool g_requestLoadtest = false;
static long long shieldEnv(const char* name, long long fallback) {
  const char* v = std::getenv(name);
  if (!v || !*v) return fallback;
  long long n = std::atoll(v);
  return n > 0 ? n : fallback;
}
// Caller holds g_rateMutex.
static void shieldRecordLocked(bool ok, const std::string& kind) {
  long long sec = nowSec();
  int slot = static_cast<int>(sec % 10);
  if (g_shieldSecs[slot] != sec) {
    g_shieldSecs[slot] = sec;
    g_shieldAllowed[slot] = 0;
    g_shieldRefused[slot] = 0;
  }
  if (ok) { g_shieldAllowed[slot]++; g_shieldAllowedTotal++; }
  else {
    g_shieldRefused[slot]++; g_shieldRefusedTotal++;
    if (!kind.empty()) g_shieldRefusedByKind[kind]++;
  }
  long long allowed = 0, refused = 0;
  for (int i = 0; i < 10; i++)
    if (sec - g_shieldSecs[i] < 10) {
      allowed += g_shieldAllowed[i];
      refused += g_shieldRefused[i];
    }
  double ratio = static_cast<double>(refused) /
      std::max<long long>(1, allowed + refused);
  std::string level =
      (refused >= shieldEnv("HACKO_SHIELD_OVERLOAD", 1000) &&
       ratio >= 0.25) ? "overload"
      : (refused >= shieldEnv("HACKO_SHIELD_BUSY", 200) &&
         ratio >= 0.1) ? "busy" : "normal";
  if (level != g_shieldLevel) {
    g_shieldLevel = level;
    std::cerr << "Swarm Shield: load " << level << " (" << refused
              << " refused, " << allowed << " allowed in 10s), "
              << "rate limits "
              << (level == "overload" ? "quartered"
                  : level == "busy" ? "halved" : "back to normal")
              << ".\n";
  }
}
static int shieldLimitLocked(int limit) {
  if (g_shieldLevel == "overload") return std::max(2, (limit + 3) / 4);
  if (g_shieldLevel == "busy") return std::max(2, (limit + 1) / 2);
  return limit;
}
static std::string shieldLevel() {
  std::lock_guard<std::mutex> lock(g_rateMutex);
  return g_shieldLevel;
}

// Hacko talks to the Swarm Shield Go service when it is on
// (HACKO_SWARM_SHIELD=1, as in Actions, or
// HACKO_SWARM_SHIELD_URL set): rate limit hits are reported,
// its reputation score drops, repeat abuse blocks the
// address, and Hacko reads the blocked list back and refuses
// those addresses. If it is down Hacko fails open on its own
// built in limits.
static std::mutex g_swarmMutex;
static std::set<std::string> g_swarmBlocked;
static std::map<std::string, long long> g_swarmReportAt;
static std::atomic<bool> g_swarmReady{false};
static std::atomic<long long> g_swarmReports{0};
static std::atomic<int> g_swarmInFlight{0};
static std::string swarmEnv(const char* name) {
  const char* v = std::getenv(name);
  return v ? std::string(v) : "";
}
static bool swarmClientOn() {
  return swarmEnv("HACKO_SWARM_SHIELD") == "1" ||
         !swarmEnv("HACKO_SWARM_SHIELD_URL").empty();
}
static std::string swarmBase() {
  std::string url = swarmEnv("HACKO_SWARM_SHIELD_URL");
  while (!url.empty() && url.back() == '/') url.pop_back();
  if (!url.empty()) return url;
  std::string host = swarmEnv("HACKO_SWARM_SHIELD_HOST");
  if (host.empty()) host = "127.0.0.1";
  std::string port = swarmEnv("HACKO_SWARM_SHIELD_PORT");
  if (port.empty()) port = "8080";
  return "http://" + host + ":" + port;
}
static int swarmPortNum() {
  std::string port = swarmEnv("HACKO_SWARM_SHIELD_PORT");
  int n = port.empty() ? 8080 : std::atoi(port.c_str());
  return n > 0 ? n : 8080;
}
static bool swarmRequest(const std::string& method,
                         const std::string& path,
                         const std::string& body, Json& out) {
  hc::Options opts;
  opts.allowPrivate = true;
  opts.timeoutSec = 2;
  opts.maxRedirects = 0;
  opts.maxBodyBytes = 131072;
  std::vector<std::pair<std::string, std::string>> headers = {
      {"Content-Type", "application/json"}};
  std::string secret = swarmEnv("HACKO_SHIELD_SECRET");
  if (secret.empty()) secret = swarmEnv("HACKO_SWARM_SHIELD_SECRET");
  if (!secret.empty())
    headers.emplace_back("X-Hacko-Shield-Secret", secret);
  hc::Result res = hc::request(method, swarmBase() + path,
                               headers, body, opts);
  if (!res.error.empty() || res.status != 200) return false;
  JsonParser parser(res.body);
  return parser.parse(out) && out.type == Json::Obj;
}
static void swarmPollBlocked() {
  if (!swarmClientOn()) return;
  Json out;
  if (swarmRequest("GET", "/api/hacko/blocked", "", out)) {
    std::set<std::string> blocked;
    const Json* list = out.find("blocked");
    if (list && list->type == Json::Arr)
      for (const Json& v : list->arr)
        if (v.type == Json::Str && blocked.size() < 100000)
          blocked.insert(v.str);
    {
      std::lock_guard<std::mutex> lock(g_swarmMutex);
      g_swarmBlocked = blocked;
    }
    if (!g_swarmReady.exchange(true))
      std::cout << "Swarm Shield running at " << swarmBase()
                << " (Hacko reports abuse to it).\n" << std::flush;
  } else if (g_swarmReady.exchange(false)) {
    std::lock_guard<std::mutex> lock(g_swarmMutex);
    g_swarmBlocked.clear();
    std::cerr << "Swarm Shield stopped answering. Hacko keeps "
                 "running on its built in protection.\n";
  }
}
static void startSwarmClient() {
  if (!swarmClientOn()) return;
  std::thread([]() {
    while (true) {
      swarmPollBlocked();
      std::this_thread::sleep_for(std::chrono::seconds(1));
    }
  }).detach();
}
static bool shieldBlockedIp(const std::string& ip) {
  if (ip.empty()) return false;
  std::string clean = ip;
  if (clean.rfind("::ffff:", 0) == 0) clean = clean.substr(7);
  std::lock_guard<std::mutex> lock(g_swarmMutex);
  return g_swarmBlocked.count(clean) > 0;
}

// Load test runs, same rules as Node: an admin starts one, the
// server makes a random token for that run only and hands it to
// the tester through its environment. Requests count as load
// test only from this machine itself (socket address, never a
// forwarded header) with the token. Stored hashed, never logged,
// forgotten when the run ends.
static std::mutex g_loadtestMutex;
static std::string g_loadtestTokenHash;
static long long g_loadtestExpires = 0;
static pid_t g_loadtestPid = 0;
static std::string g_loadtestRunId, g_loadtestStartedBy;
static long long g_loadtestStartedAt = 0;
static Json g_loadtestParams;
static bool g_loadtestBuilding = false;
static bool g_loadtestBuildCancelled = false;
static bool g_loadtestStopping = false;
static pid_t g_loadtestBuildPid = 0;
static std::string g_loadtestBuildError;
static int g_listenPort = 3000;
static bool loadtestOk(const std::string& socketIp,
                       const std::string& given) {
  std::string ip = socketIp;
  if (ip.rfind("::ffff:", 0) == 0) ip = ip.substr(7);
  if (ip != "127.0.0.1" && ip != "::1") return false;
  if (given.size() != 64) return false;
  for (char c : given) {
    bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    if (!ok) return false;
  }
  std::lock_guard<std::mutex> lock(g_loadtestMutex);
  if (g_loadtestTokenHash.empty() || nowMs() > g_loadtestExpires)
    return false;
  return constantTimeEqual(toHex(sha256(given)), g_loadtestTokenHash);
}
static std::string loadtestBin() {
  std::vector<std::string> candidates;
  if (const char* env = std::getenv("HACKO_LOADTEST_BIN"))
    candidates.push_back(env);
  candidates.push_back("tools/hacko-loadtest");
  candidates.push_back("./hacko-loadtest");
  for (const std::string& bin : candidates)
    if (access(bin.c_str(), X_OK) == 0) return bin;
  return "";
}
// Fixed compiler list, fixed arguments, no user input in the
// build command. An admin pressing Start builds the tester
// once if the binary is missing.
static std::string loadtestCompiler() {
  const char* pathEnv = std::getenv("PATH");
  if (!pathEnv) return "";
  std::string path = pathEnv;
  const char* names[] = {"g++", "c++", "clang++"};
  size_t start = 0;
  std::vector<std::string> dirs;
  while (start <= path.size()) {
    size_t colon = path.find(':', start);
    if (colon == std::string::npos) colon = path.size();
    if (colon > start) dirs.push_back(path.substr(start, colon - start));
    start = colon + 1;
  }
  for (const char* name : names)
    for (const std::string& dir : dirs) {
      std::string full = dir + "/" + name;
      if (access(full.c_str(), X_OK) == 0) return full;
    }
  return "";
}
static std::string loadtestBinaryState() {
  {
    std::lock_guard<std::mutex> lock(g_loadtestMutex);
    if (g_loadtestBuilding) return "building";
  }
  if (!loadtestBin().empty()) return "ready";
  return loadtestCompiler().empty() ? "no-compiler" : "will-build";
}
struct LoadtestParams {
  long long users = 100, duration = 60, voice = 24, ramp = 50;
  double msgRate = 2;
};
static bool loadtestLaunch(const std::string& bin,
                           const std::string& username,
                           const std::string& ip,
                           const LoadtestParams& prm) {
  std::string runId = randomHex(3);
  std::string token = randomHex(32);
  unlink(".loadtest-stop");
  unlink(".loadtest-status.json");
  std::string url = "http://127.0.0.1:" +
      std::to_string(g_listenPort);
  std::string usersS = std::to_string(prm.users);
  std::string durationS = std::to_string(prm.duration);
  std::string rampS = std::to_string(prm.ramp);
  std::string voiceS = std::to_string(prm.voice);
  std::string msgRateS = std::to_string(prm.msgRate);
  pid_t pid = fork();
  if (pid < 0) return false;
  if (pid == 0) {
    setenv("HACKO_LOADTEST_TOKEN", token.c_str(), 1);
    execl(bin.c_str(), bin.c_str(), "--url", url.c_str(),
          "--users", usersS.c_str(), "--duration", durationS.c_str(),
          "--ramp", rampS.c_str(), "--msg-rate", msgRateS.c_str(),
          "--voice", voiceS.c_str(), "--run-id", runId.c_str(),
          "--status-file", ".loadtest-status.json",
          "--stop-file", ".loadtest-stop",
          static_cast<char*>(nullptr));
    _exit(127);
  }
  {
    std::lock_guard<std::mutex> lock(g_loadtestMutex);
    g_loadtestPid = pid;
    g_loadtestTokenHash = toHex(sha256(token));
    g_loadtestExpires = nowMs() +
        (prm.duration + prm.users / prm.ramp + 300) * 1000;
    g_loadtestRunId = runId;
    g_loadtestStartedBy = username;
    g_loadtestStartedAt = nowMs();
    Json params = Json::object();
    params.set("users", Json::number(prm.users));
    params.set("duration", Json::number(prm.duration));
    params.set("voice", Json::number(prm.voice));
    params.set("ramp", Json::number(prm.ramp));
    params.set("msgRate", Json::number(prm.msgRate));
    g_loadtestParams = params;
  }
  audit("loadtest_started", ip, username);
  return true;
}
// Returns an error string, or empty when building or running.
static std::string loadtestStart(const std::string& username,
                                 const std::string& ip,
                                 const LoadtestParams& prm) {
  {
    std::lock_guard<std::mutex> lock(g_loadtestMutex);
    if (g_loadtestBuilding)
      return "Load tester is already building.";
    if (g_loadtestPid > 0) {
      int status = 0;
      if (waitpid(g_loadtestPid, &status, WNOHANG) == 0)
        return "A load test is already running.";
      g_loadtestPid = 0;
      g_loadtestTokenHash.clear();
      g_loadtestExpires = 0;
    }
  }
  std::string bin = loadtestBin();
  if (!bin.empty()) {
    if (!loadtestLaunch(bin, username, ip, prm))
      return "Could not start load test.";
    return "";
  }
  if (access("tools/hacko-loadtest.cpp", R_OK) != 0)
    return "Load tester source is missing: tools/hacko-loadtest.cpp";
  std::string compiler = loadtestCompiler();
  if (compiler.empty())
    return "No C++ compiler on this server, so the load tester "
           "cannot build. Install g++, then press Start again.";
  {
    std::lock_guard<std::mutex> lock(g_loadtestMutex);
    if (g_loadtestBuilding)
      return "Load tester is already building.";
    g_loadtestBuilding = true;
    g_loadtestBuildCancelled = false;
    g_loadtestBuildError.clear();
    g_loadtestStartedBy = username;
    g_loadtestStartedAt = nowMs();
    Json params = Json::object();
    params.set("users", Json::number(prm.users));
    params.set("duration", Json::number(prm.duration));
    params.set("voice", Json::number(prm.voice));
    params.set("ramp", Json::number(prm.ramp));
    params.set("msgRate", Json::number(prm.msgRate));
    g_loadtestParams = params;
  }
  audit("loadtest_build_started", ip, username);
  std::thread([compiler, username, ip, prm]() {
    std::string tmpOut = "tools/hacko-loadtest.building-" +
        std::to_string(getpid());
    pid_t pid = fork();
    int code = 127;
    if (pid == 0) {
      int fd = open(".loadtest-build.log",
                    O_WRONLY | O_CREAT | O_TRUNC, 0600);
      if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); close(fd); }
      execl(compiler.c_str(), compiler.c_str(), "-O2",
            "-std=c++17", "-pthread", "-o", tmpOut.c_str(),
            "tools/hacko-loadtest.cpp",
            static_cast<char*>(nullptr));
      _exit(127);
    }
    if (pid > 0) {
      {
        std::lock_guard<std::mutex> lock(g_loadtestMutex);
        g_loadtestBuildPid = pid;
      }
      long long deadline = nowMs() + 120000;
      while (true) {
        int status = 0;
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) {
          code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
          break;
        }
        if (nowMs() > deadline) {
          kill(pid, SIGKILL);
          waitpid(pid, &status, 0);
          code = 124;
          break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
    }
    bool cancelled = false;
    {
      std::lock_guard<std::mutex> lock(g_loadtestMutex);
      cancelled = g_loadtestBuildCancelled;
      g_loadtestBuilding = false;
      g_loadtestBuildPid = 0;
    }
    if (cancelled) {
      unlink(tmpOut.c_str());
      audit("loadtest_build_stopped", ip, username);
      return;
    }
    if (code != 0) {
      unlink(tmpOut.c_str());
      std::string log;
      std::ifstream in(".loadtest-build.log");
      if (in) log.assign(std::istreambuf_iterator<char>(in),
                         std::istreambuf_iterator<char>());
      if (code == 124) log += "\nBuild timed out after 120 seconds.";
      if (log.size() > 4000) log = log.substr(log.size() - 4000);
      if (log.empty())
        log = "Build failed with code " + std::to_string(code) + ".";
      {
        std::lock_guard<std::mutex> lock(g_loadtestMutex);
        g_loadtestBuildError = log;
      }
      audit("loadtest_build_failed", ip, username);
      return;
    }
    if (rename(tmpOut.c_str(), "tools/hacko-loadtest") != 0) {
      std::lock_guard<std::mutex> lock(g_loadtestMutex);
      g_loadtestBuildError =
          "Built, but could not save tools/hacko-loadtest.";
      audit("loadtest_build_failed", ip, username);
      return;
    }
    chmod("tools/hacko-loadtest", 0755);
    audit("loadtest_built", ip, username);
    loadtestLaunch("tools/hacko-loadtest", username, ip, prm);
  }).detach();
  return "";
}
static Json shieldStatusJson();
static Json loadtestStatusJson() {
  Json root = Json::object();
  bool running = false;
  {
    std::lock_guard<std::mutex> lock(g_loadtestMutex);
    if (g_loadtestPid > 0) {
      int status = 0;
      pid_t done = waitpid(g_loadtestPid, &status, WNOHANG);
      if (done == g_loadtestPid) {
        g_loadtestPid = 0;
        g_loadtestTokenHash.clear();
        g_loadtestExpires = 0;
      } else running = true;
    }
    root.set("running", Json::boolean(running));
    root.set("building", Json::boolean(g_loadtestBuilding));
    root.set("phase", Json::string(g_loadtestBuilding
        ? "building" : running ? "running" : "idle"));
    root.set("buildError", Json::string(g_loadtestBuildError));
    root.set("runId", Json::string(g_loadtestRunId));
    root.set("startedBy", Json::string(g_loadtestStartedBy));
    root.set("startedAt", Json::number(
        static_cast<double>(g_loadtestStartedAt)));
    root.set("params", g_loadtestParams.type == Json::Obj
        ? g_loadtestParams : Json());
  }
  std::ifstream in(".loadtest-status.json");
  if (in) {
    std::string text((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    Json status;
    JsonParser parser(text);
    if (parser.parse(status)) root.set("status", status);
  }
  root.set("shield", shieldStatusJson());
  root.set("binaryReady", Json::boolean(!loadtestBin().empty()));
  std::string state = loadtestBinaryState();
  root.set("binaryState", Json::string(state));
  std::string compiler = loadtestCompiler();
  root.set("compiler", Json::string(state == "no-compiler"
      ? "" : compiler.substr(compiler.rfind('/') == std::string::npos
          ? 0 : compiler.rfind('/') + 1)));
  root.set("buildCommand", Json::string(
      "g++ -O2 -std=c++17 -pthread -o tools/hacko-loadtest "
      "tools/hacko-loadtest.cpp"));
  return root;
}

static void shieldReportIp(const std::string& ipIn,
                           const std::string& kindIn);
static void shieldReportFromKey(const std::string& key) {
  if (!swarmClientOn()) return;
  std::string ip;
  size_t pos = key.rfind("ip:");
  if (pos != std::string::npos) ip = key.substr(pos + 3);
  else if (key.rfind("login-fail:", 0) == 0) {
    size_t colon = key.rfind(':');
    if (colon != std::string::npos) ip = key.substr(colon + 1);
  }
  if (ip.rfind("::ffff:", 0) == 0) ip = ip.substr(7);
  if (ip.empty() || ip.size() > 45 ||
      (ip.find('.') == std::string::npos &&
       ip.find(':') == std::string::npos))
    return;
  for (char c : ip) {
    bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F') || c == '.' || c == ':';
    if (!ok) return;
  }
  std::string kind = key.substr(0, key.find(':'));
  long long now = nowMs();
  {
    std::lock_guard<std::mutex> lock(g_swarmMutex);
    std::string throttleKey = ip + "|" + kind;
    if (now - g_swarmReportAt[throttleKey] < 200) return;
    g_swarmReportAt[throttleKey] = now;
    if (g_swarmReportAt.size() > 10000) g_swarmReportAt.clear();
  }
  if (g_swarmInFlight >= 32) return;
  g_swarmReports++;
  std::thread([ip, kind]() {
    g_swarmInFlight++;
    Json body = Json::object();
    body.set("ip", Json::string(ip));
    body.set("kind", Json::string(kind));
    body.set("weight", Json::number(1));
    Json out;
    swarmRequest("POST", "/api/hacko/abuse",
                 jsonStringify(body), out);
    swarmPollBlocked();
    g_swarmInFlight--;
  }).detach();
}

static bool isPrivateIp(const std::string& ipIn) {
  std::string ip = ipIn;
  if (ip.rfind("::ffff:", 0) == 0) ip = ip.substr(7);
  if (ip == "::1" || ip.rfind("127.", 0) == 0 ||
      ip.rfind("10.", 0) == 0 || ip.rfind("192.168.", 0) == 0 ||
      ip.rfind("169.254.", 0) == 0 || ip.rfind("fe80:", 0) == 0)
    return true;
  if (ip.rfind("172.", 0) == 0) {
    int second = std::atoi(ip.c_str() + 4);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}
static void shieldReportIp(const std::string& ipIn,
                           const std::string& kindIn) {
  if (!swarmClientOn() || ipIn.empty()) return;
  std::string ip = ipIn;
  if (ip.rfind("::ffff:", 0) == 0) ip = ip.substr(7);
  if (isPrivateIp(ip)) return;
  std::string kind = kindIn.empty() ? "rate-limit" : kindIn;
  long long now = nowMs();
  {
    std::lock_guard<std::mutex> lock(g_swarmMutex);
    std::string throttleKey = ip + "|" + kind;
    if (now - g_swarmReportAt[throttleKey] < 200) return;
    g_swarmReportAt[throttleKey] = now;
    if (g_swarmReportAt.size() > 10000) g_swarmReportAt.clear();
  }
  if (g_swarmInFlight >= 32) return;
  g_swarmReports++;
  std::thread([ip, kind]() {
    g_swarmInFlight++;
    Json body = Json::object();
    body.set("ip", Json::string(ip));
    body.set("kind", Json::string(kind));
    body.set("weight", Json::number(1));
    Json out;
    swarmRequest("POST", "/api/hacko/abuse",
                 jsonStringify(body), out);
    swarmPollBlocked();
    g_swarmInFlight--;
  }).detach();
}

// Token bucket: burst up to the limit, refill steady over the window.
static bool rateAllow(const std::string& key, int limit, long long windowSec,
                      const std::string& ipIn = "") {
  if (g_requestLoadtest) return true;
  std::string ip = ipIn.empty() ? g_requestIp : ipIn;
  std::unique_lock<std::mutex> lock(g_rateMutex);
  rateEvictLocked();
  int effective = shieldLimitLocked(limit);
  RateState& st = g_rate[key];
  st.lastSeen = nowSec();
  long long now = nowMs();
  if (st.tokens < 0 || st.tokenLimit != limit) {
    st.tokens = effective;
    st.tokenLimit = limit;
    st.tokenLastMs = now;
  }
  double refill = (now - st.tokenLastMs) / 1000.0 *
      (static_cast<double>(effective) / windowSec);
  st.tokens = std::min(static_cast<double>(effective), st.tokens + refill);
  st.tokenLastMs = now;
  if (st.tokens < 1) {
    shieldRecordLocked(false, key.substr(0, key.find(':')));
    lock.unlock();
    if (!ip.empty())
      shieldReportIp(ip, key.substr(0, key.find(':')));
    else
      shieldReportFromKey(key);
    return false;
  }
  st.tokens -= 1;
  shieldRecordLocked(true, "");
  return true;
}
static Json shieldStatusJson() {
  Json root = Json::object();
  root.set("on", Json::boolean(true));
  root.set("level", Json::string(shieldLevel()));
  root.set("goReady", Json::boolean(g_swarmReady.load()));
  root.set("goService", Json::number(
      g_swarmReady.load() ? swarmPortNum() : 0));
  {
    std::lock_guard<std::mutex> lock(g_swarmMutex);
    root.set("blocked", Json::number(
        static_cast<double>(g_swarmBlocked.size())));
  }
  root.set("reports", Json::number(
      static_cast<double>(g_swarmReports.load())));
  root.set("blockedHits", Json::number(
      static_cast<double>(g_swarmBlockedHits.load())));
  root.set("allowed", Json::number(
      static_cast<double>(g_shieldAllowedTotal.load())));
  root.set("refused", Json::number(
      static_cast<double>(g_shieldRefusedTotal.load())));
  Json kinds = Json::object();
  {
    std::lock_guard<std::mutex> lock(g_rateMutex);
    for (auto& kv : g_shieldRefusedByKind)
      kinds.set(kv.first, Json::number(static_cast<double>(kv.second)));
    root.set("rateBuckets", Json::number(
        static_cast<double>(g_rate.size())));
  }
  root.set("refusedByKind", kinds);
  root.set("failMode", Json::string(
      "open on built in limits if Go service is down"));
  return root;
}
static int rateRemaining(const std::string& key, int limit, long long windowSec) {
  std::lock_guard<std::mutex> lock(g_rateMutex);
  auto it = g_rate.find(key);
  if (it == g_rate.end() || it->second.tokens < 0) return limit;
  double refill = (nowMs() - it->second.tokenLastMs) / 1000.0 *
      (static_cast<double>(limit) / windowSec);
  return std::max(0, static_cast<int>(std::min(
      static_cast<double>(limit), it->second.tokens + refill)));
}
static bool accountLocked(const std::string& username) {
  std::lock_guard<std::mutex> lock(g_rateMutex);
  auto it = g_rate.find("acct:" + username);
  return it != g_rate.end() && it->second.lockedUntil > nowSec();
}
static void accountFailure(const std::string& username) {
  std::lock_guard<std::mutex> lock(g_rateMutex);
  rateEvictLocked();
  RateState& st = g_rate["acct:" + username];
  st.lastSeen = nowSec();
  st.failures++;
  if (st.failures >= 5) {
    long long secs = 60LL << std::min(st.lockLevel, 4);
    st.lockedUntil = nowSec() + secs;
    st.lockLevel++;
    st.failures = 0;
  }
}
static void accountSuccess(const std::string& username) {
  std::lock_guard<std::mutex> lock(g_rateMutex);
  g_rate.erase("acct:" + username);
}

// Realtime clients.
struct SseClient {
  int fd;
  std::string userId;
  std::mutex writeMutex;
  std::atomic<bool> dead{false};
  // Backpressure queue, guarded by writeMutex. A slow client queues
  // up to a cap, then drops to reconnect and catch up, instead of
  // stalling fan-out for everyone else.
  std::string queue;
};
static std::mutex g_sseMutex;
static std::vector<std::shared_ptr<SseClient>> g_sseClients;
// Replay ring: every broadcast gets an id and is kept briefly, so a
// client whose SSE connection drops (tunnel hiccup, laptop sleep)
// gets the events it missed on reconnect via Last-Event-ID instead
// of silently losing call signals and messages. Same as Node.
struct SseReplay {
  long long id;
  std::string payload;
  bool everyone;
  std::vector<std::string> onlyUsers;
};
static long long g_sseNextId = 1;
static std::vector<SseReplay> g_sseRing;
static std::set<std::string> onlineUsers() {
  std::lock_guard<std::mutex> lock(g_sseMutex);
  std::set<std::string> out;
  for (auto& c : g_sseClients) if (!c->dead) out.insert(c->userId);
  return out;
}
static bool sendAllFd(int fd, const std::string& data, bool nonBlocking) {
  size_t off = 0;
  while (off < data.size()) {
    int flags = MSG_NOSIGNAL | (nonBlocking ? MSG_DONTWAIT : 0);
    ssize_t n = send(fd, data.data() + off, data.size() - off, flags);
    if (n > 0) { off += static_cast<size_t>(n); continue; }
    if (n < 0 && errno == EINTR) continue;
    return false;
  }
  return true;
}
// SSE frames go out as HTTP chunks. Without chunked encoding the
// body is close-delimited and proxies (Cloudflare quick tunnel)
// buffer events instead of flushing them, so rings and messages
// never arrive live through a tunnel even though direct works.
static std::string sseChunk(const std::string& data) {
  std::ostringstream out;
  out << std::hex << data.size() << "\r\n" << data << "\r\n";
  return out.str();
}
static int broadcast(const std::string& event, const Json& data,
                      const std::vector<std::string>* onlyUsers) {
  std::string payload;
  std::vector<std::shared_ptr<SseClient>> clients;
  {
    // Id, ring entry and client list are taken together so a
    // reconnecting client can neither miss nor double an event.
    std::lock_guard<std::mutex> lock(g_sseMutex);
    long long id = g_sseNextId++;
    payload = "id: " + std::to_string(id) + "\nevent: " + event +
        "\ndata: " + jsonStringify(data) + "\n\n";
    SseReplay entry;
    entry.id = id;
    entry.payload = payload;
    entry.everyone = onlyUsers == nullptr;
    if (onlyUsers) entry.onlyUsers = *onlyUsers;
    g_sseRing.push_back(std::move(entry));
    if (g_sseRing.size() > 500)
      g_sseRing.erase(g_sseRing.begin(),
          g_sseRing.begin() + (g_sseRing.size() - 500));
    clients = g_sseClients;
  }
  int delivered = 0;
  std::string chunk = sseChunk(payload);
  for (auto& c : clients) {
    if (c->dead) continue;
    if (onlyUsers &&
        std::find(onlyUsers->begin(), onlyUsers->end(), c->userId) == onlyUsers->end())
      continue;
    std::lock_guard<std::mutex> wlock(c->writeMutex);
    if (c->queue.size() + chunk.size() > 131072) {
      c->dead = true;
      continue;
    }
    c->queue += chunk;
    size_t sent = 0;
    while (sent < c->queue.size()) {
      ssize_t n = send(c->fd, c->queue.data() + sent,
          c->queue.size() - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
      if (n > 0) { sent += static_cast<size_t>(n); continue; }
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
      c->dead = true;
      break;
    }
    c->queue.erase(0, sent);
    if (!c->dead) delivered++;
  }
  std::lock_guard<std::mutex> lock(g_sseMutex);
  g_sseClients.erase(
      std::remove_if(g_sseClients.begin(), g_sseClients.end(),
                     [](const std::shared_ptr<SseClient>& c) { return c->dead.load(); }),
      g_sseClients.end());
  return delivered;
}
// Rings waiting for the other person's screen to confirm the popup.
// Held briefly and redelivered when their event stream reconnects,
// so a tunnel hiccup or a just-opened tab cannot swallow a call.
struct PendingRing {
  std::string fromId, toId, callId, payload;
  long long expires = 0;
  bool acked = false;
};
static std::vector<PendingRing> g_pendingRings;
static void pendingRingStore(const std::string& fromId,
    const std::string& toId, const std::string& callId,
    const std::string& payload) {
  std::lock_guard<std::mutex> lock(g_sseMutex);
  long long now = nowMs();
  g_pendingRings.erase(std::remove_if(g_pendingRings.begin(),
      g_pendingRings.end(), [&](const PendingRing& r) {
        return r.expires < now ||
            (r.fromId == fromId && r.toId == toId && r.callId == callId);
      }), g_pendingRings.end());
  PendingRing ring;
  ring.fromId = fromId; ring.toId = toId; ring.callId = callId;
  ring.payload = payload; ring.expires = now + 60000;
  g_pendingRings.push_back(ring);
}
static void pendingRingAck(const std::string& fromId,
    const std::string& toId, const std::string& callId) {
  std::lock_guard<std::mutex> lock(g_sseMutex);
  for (auto& r : g_pendingRings)
    if (r.toId == fromId && r.fromId == toId &&
        (callId.empty() || r.callId == callId)) r.acked = true;
}
// Call signal inbox, same as Node: SSE is the fast path, a tunnel
// can buffer it, so every call signal is also kept briefly per
// recipient and the page polls it once a second, deduping by
// signalId. Ring and join land either way.
struct InboxSignal { long long id = 0; long long ts = 0; Json payload; };
static std::map<std::string, std::vector<InboxSignal>> g_signalInbox;
static long long g_signalSeq = 0;
static void signalInboxStore(Json& payload,
    const std::vector<std::string>& recipients) {
  std::lock_guard<std::mutex> lock(g_sseMutex);
  long long id = ++g_signalSeq;
  long long ts = nowMs();
  payload.set("signalId", Json::number(static_cast<double>(id)));
  payload.set("ts", Json::number(static_cast<double>(ts)));
  for (auto& to : recipients) {
    auto& list = g_signalInbox[to];
    InboxSignal entry;
    entry.id = id; entry.ts = ts; entry.payload = payload;
    list.push_back(entry);
    while (!list.empty() &&
        (list.front().ts < ts - 90000 || list.size() > 300))
      list.erase(list.begin());
  }
}
static void pendingRingClear(const std::string& a, const std::string& b,
    const std::string& callId) {
  std::lock_guard<std::mutex> lock(g_sseMutex);
  g_pendingRings.erase(std::remove_if(g_pendingRings.begin(),
      g_pendingRings.end(), [&](const PendingRing& r) {
        bool pair = (r.fromId == a && r.toId == b) ||
                    (r.fromId == b && r.toId == a);
        return pair && (callId.empty() || r.callId == callId);
      }), g_pendingRings.end());
}
static std::vector<std::string> pendingRingsFor(
    const std::string& userId) {
  std::lock_guard<std::mutex> lock(g_sseMutex);
  long long now = nowMs();
  std::vector<std::string> out;
  for (auto& r : g_pendingRings)
    if (r.toId == userId && !r.acked && r.expires >= now)
      out.push_back(r.payload);
  return out;
}
static std::atomic<bool> g_presencePending{false};
static void broadcastPresence() {
  // Coalesce join/leave storms: one presence fan-out a second at
  // most, not one per connection change.
  if (g_presencePending.exchange(true)) return;
  std::thread([]() {
    std::this_thread::sleep_for(std::chrono::seconds(1));
    g_presencePending = false;
    Json data = Json::object();
    Json online = Json::array();
    for (auto& id : onlineUsers()) online.arr.push_back(Json::string(id));
    data.set("online", online);
    broadcast("presence", data, nullptr);
  }).detach();
}
static std::vector<std::string> dmAudience(const std::string& room) {
  std::vector<std::string> out;
  if (room.rfind("dm.", 0) != 0) return out;
  std::string rest = room.substr(3);
  size_t dot = rest.find('.');
  if (dot == std::string::npos) return out;
  out.push_back(rest.substr(0, dot));
  out.push_back(rest.substr(dot + 1));
  return out;
}
static bool isGuestLocked(const std::string& userId) {
  const User* u = findUserLocked(userId);
  return u && u->role == "guest";
}
static bool isChannelMemberLocked(const Channel& c, const std::string& userId) {
  // A channel in a non-default org also needs org membership, even
  // for admins and even when the channel itself is public.
  std::string orgId = channelOrgIdLocked(c.id);
  if (orgId != kDefaultOrgId && !isOrgMemberLocked(orgId, userId))
    return false;
  // Guests only count as members when they are on the explicit list.
  if (!c.membersSet && !c.isPrivate && !isGuestLocked(userId))
    return true;  // old/seeded public channel
  return containsId(c.members, userId);
}
static std::vector<std::string> effectiveMembersLocked(const Channel& c) {
  std::string orgId = channelOrgIdLocked(c.id);
  if (orgId != kDefaultOrgId) {
    std::vector<Org> orgs = loadOrgsLocked();
    const Org* org = findOrgIn(orgs, orgId);
    if (!org) return {};
    // A public org channel belongs to the whole org.
    if (!c.isPrivate) return org->members;
    std::vector<std::string> out;
    for (auto& id : c.members)
      if (orgHasMember(*org, id) && !containsId(out, id))
        out.push_back(id);
    return out;
  }
  if (!c.membersSet && !c.isPrivate) {
    std::vector<std::string> out;
    for (auto& u : g_db.users)
      if (!u.bot && u.role != "guest") out.push_back(u.id);
    for (auto& id : c.members)
      if (!containsId(out, id)) out.push_back(id);
    return out;
  }
  return c.members;
}
// Turn a legacy public channel (everyone joined) into an explicit list
// before join/leave/invite changes it.
static void materializeMembersLocked(Channel& c) {
  if (c.membersSet) return;
  c.members = effectiveMembersLocked(c);
  c.membersSet = true;
}
static bool canSeeChannelLocked(const User& user, const Channel& c) {
  // Non-default org channels are invisible outside the org, public
  // or not, admin or not. Guests also need the explicit channel
  // member list on top of org membership.
  std::string orgId = channelOrgIdLocked(c.id);
  if (orgId != kDefaultOrgId && !isOrgMemberLocked(orgId, user.id))
    return false;
  if (user.role == "guest") return isChannelMemberLocked(c, user.id);
  return !c.isPrivate || isChannelMemberLocked(c, user.id);
}
// Read access: DM participant, private member, or anyone for public preview.
static bool canAccessRoomLocked(const User& user, const std::string& room) {
  if (!validRoomId(room)) return false;
  if (room.rfind("dm.", 0) == 0) {
    auto parts = dmAudience(room);
    if (parts.size() != 2) return false;
    bool mine = parts[0] == user.id || parts[1] == user.id;
    std::string other = parts[0] == user.id ? parts[1] : parts[0];
    const User* otherUser = findUserLocked(other);
    if (!mine || !otherUser) return false;
    // DM participants must share an org. The bot is in no org, so
    // the welcome DM with it stays open.
    if (user.bot || otherUser->bot) return true;
    return shareOrgLocked(user.id, other);
  }
  const Channel* c = findChannelLocked(room);
  return c && canSeeChannelLocked(user, *c);
}
// Joined/member check, ignoring archived.
static bool isJoinedRoomLocked(const User& user, const std::string& room) {
  if (room.rfind("dm.", 0) == 0) return canAccessRoomLocked(user, room);
  const Channel* c = findChannelLocked(room);
  return c && isChannelMemberLocked(*c, user.id);
}
// Post access: joined/member and not archived.
static bool canPostRoomLocked(const User& user, const std::string& room) {
  if (!isJoinedRoomLocked(user, room)) return false;
  if (room.rfind("dm.", 0) == 0) return true;
  const Channel* c = findChannelLocked(room);
  return c && !c->archived;
}

static const RoomPref* roomPrefLocked(const std::string& userId,
                                      const std::string& room) {
  for (auto& pref : g_db.roomPrefs)
    if (pref.userId == userId && pref.room == room) return &pref;
  return nullptr;
}
static RoomPref& roomPrefMutLocked(const std::string& userId,
                                   const std::string& room) {
  for (auto& pref : g_db.roomPrefs)
    if (pref.userId == userId && pref.room == room) return pref;
  RoomPref pref;
  pref.userId = userId; pref.room = room;
  g_db.roomPrefs.push_back(pref);
  return g_db.roomPrefs.back();
}
static bool relContains(const std::vector<PairRel>& list,
                        const std::string& userId, const std::string& targetId) {
  for (auto& r : list)
    if (r.userId == userId && r.targetId == targetId) return true;
  return false;
}
static bool authorHiddenLocked(const std::string& viewerId,
                               const std::string& authorId) {
  if (viewerId.empty() || viewerId == authorId) return false;
  return relContains(g_db.blocks, viewerId, authorId) ||
         relContains(g_db.userMutes, viewerId, authorId);
}
static bool isBlockedLocked(const std::string& blockerId,
                            const std::string& targetId) {
  return relContains(g_db.blocks, blockerId, targetId);
}
static bool eitherBlockedLocked(const std::string& a, const std::string& b) {
  return isBlockedLocked(a, b) || isBlockedLocked(b, a);
}
// Caller holds g_dbMutex. Drops every credential a banned or
// deactivated user could still use: sessions, API tokens, OAuth
// access/refresh tokens, magic links, push subscriptions, and live
// SSE streams. Does not save.
// Narrower revocation for password change/reset/SCIM: sessions
// (except an optionally kept one), API tokens, OAuth tokens and magic
// links. Optionally clears TOTP for a provisioned password reset.
static void revokeUserCredentialsLocked(const std::string& userId,
                                        const std::string& keepSession = "",
                                        bool clearTotp = false) {
  for (auto it = g_db.sessions.begin(); it != g_db.sessions.end();)
    it = (it->second.userId == userId && it->first != keepSession)
        ? g_db.sessions.erase(it) : std::next(it);
  g_db.extras.erase(
      std::remove_if(g_db.extras.begin(), g_db.extras.end(),
          [&](const Extra& e) {
            return e.ownerId == userId &&
                   (e.kind == "api_token" || e.kind == "oauth_code" ||
                    e.kind == "oauth_access" ||
                    e.kind == "oauth_refresh" ||
                    e.kind == "magic_link" ||
                    e.kind == "totp_pending");
          }),
      g_db.extras.end());
  if (clearTotp) {
    for (auto& u : g_db.users)
      if (u.id == userId) {
        u.totpEnabled = false;
        u.totpSecretEnc.clear();
      }
    g_db.extras.erase(
        std::remove_if(g_db.extras.begin(), g_db.extras.end(),
            [&](const Extra& e) {
              return e.ownerId == userId && e.kind == "totp_state";
            }),
        g_db.extras.end());
  }
}
static void revokeUserAccessLocked(const std::string& userId) {
  for (auto it = g_db.sessions.begin(); it != g_db.sessions.end();)
    it = it->second.userId == userId ? g_db.sessions.erase(it)
                                     : std::next(it);
  g_db.extras.erase(
      std::remove_if(g_db.extras.begin(), g_db.extras.end(),
          [&](const Extra& e) {
            return e.ownerId == userId &&
                   (e.kind == "api_token" || e.kind == "oauth_code" ||
                    e.kind == "oauth_access" ||
                    e.kind == "oauth_refresh" || e.kind == "magic_link" ||
                    e.kind == "push_subscription" ||
                    e.kind == "trusted_device");
          }),
      g_db.extras.end());
  std::lock_guard<std::mutex> sseLock(g_sseMutex);
  for (auto& c : g_sseClients) {
    if (c->userId != userId) continue;
    c->dead = true;
    shutdown(c->fd, SHUT_RDWR);
  }
}
static bool containsWordFilteredLocked(const std::string& text) {
  std::string lower = toLower(text);
  for (auto& word : g_db.wordFilter)
    if (!word.empty() && lower.find(word) != std::string::npos) return true;
  return false;
}
// ---- Generic extras (Slack parity features) ----
// Forward declarations for helpers defined below.
static Json decorateMessageLocked(const Message& m, const std::string& viewerId);
static std::string dmRoomId(const std::string& a, const std::string& b);
static std::string postBlockReasonLocked(const User& user,
                                         const std::string& room,
                                         const std::string& text, int& status);

// Scope: 1 private, 2 channel, 3 workspace, 4 admin, 0 unknown kind.
static int extraScope(const std::string& kind) {
  static const char* privateKinds[] = {
      "message_template", "quick_reply", "saved_section", "later_item",
      "search_history", "status_preset", "sidebar_section", "section_channel",
      "notification_schedule", "email_digest", "mobile_push",
      "desktop_notification", "device", "onboarding", "emoji_alias",
      "profile_extra", "call_history", "missed_call", "focus_setting",
      "accessibility_setting", "api_token", "personal_note", "search_preset",
      "notification_inbox", "focus_block", "profile_photo", "profile_cover",
      "working_hours", "calendar_busy", "pronunciation", "app_install",
      "app_shortcut", "push_subscription", "daily_recap_pref", "clip_playlist",
      "huddle_pref", "account_memory_pref", "remembered_server",
      "search_answer", "interactive_action", "call_device",
      "sidebar_pref"};
  static const char* channelKinds[] = {
      "canvas_doc", "list_board", "list_item", "huddle_note", "workflow",
      "clip", "file_comment", "file_version", "file_share", "message_report",
      "join_request", "external_invite", "channel_manager", "shared_channel",
      "channel_permission", "posting_permission", "retention_policy",
      "moderation_rule", "dlp_rule",
      "connect_dm", "shared_invite", "canvas_comment", "canvas_version",
      "canvas_share", "canvas_embed", "list_field", "list_view",
      "list_automation", "clip_comment", "clip_transcript", "clip_caption",
      "huddle_thread", "huddle_recording", "workflow_run", "huddle_chat",
      "workflow_permission", "app_home", "bot_button", "bot_modal"};
  static const char* workspaceKinds[] = {
      "user_group", "bot_app", "outgoing_webhook", "canvas_template",
      "list_template", "workflow_template", "channel_template",
      "custom_profile_field", "org_chart", "guest_access",
      "external_directory", "slash_directory", "import_record"};
  static const char* adminKinds[] = {
      "role_permission", "sso_config", "scim_config", "ekm_config",
      "compliance_export", "domain_setting", "session_policy",
      "password_policy", "ip_allowlist", "audit_saved_filter",
      "data_retention", "invite_approval",
      "analytics_export", "bulk_action", "channel_retention",
      "file_restriction", "approved_domain", "auth_policy", "audit_stream",
      "file_retention"};
  for (auto* k : privateKinds) if (kind == k) return 1;
  for (auto* k : channelKinds) if (kind == k) return 2;
  for (auto* k : workspaceKinds) if (kind == k) return 3;
  for (auto* k : adminKinds) if (kind == k) return 4;
  return 0;
}
static bool extraKindIn(const std::string& kind, const char* const* list,
                        size_t count) {
  for (size_t i = 0; i < count; i++) if (kind == list[i]) return true;
  return false;
}
// Channel kinds a mod, admin or the channel creator may write.
static bool extraRestrictedChannelKind(const std::string& kind) {
  static const char* kinds[] = {
      "workflow", "external_invite", "channel_manager", "shared_channel",
      "channel_permission", "posting_permission", "retention_policy",
      "moderation_rule", "dlp_rule", "connect_dm",
      "shared_invite", "canvas_share", "list_automation",
      "workflow_permission", "app_home", "bot_button", "bot_modal",
      "file_share", "file_version", "workflow_run", "huddle_recording"};
  return extraKindIn(kind, kinds, sizeof(kinds) / sizeof(kinds[0]));
}
// Channel kinds allowed in a DM room.
static bool extraDmKind(const std::string& kind) {
  static const char* kinds[] = {"canvas_doc", "list_board", "list_item",
                                "huddle_note", "clip", "workflow",
                                "file_comment", "connect_dm",
                                "canvas_comment", "canvas_version",
                                "canvas_share", "canvas_embed", "list_field",
                                "list_view", "list_automation", "clip_comment",
                                "clip_transcript", "clip_caption",
                                "huddle_thread", "huddle_recording",
                                "workflow_run", "huddle_chat", "app_home",
                                "bot_button", "bot_modal"};
  return extraKindIn(kind, kinds, sizeof(kinds) / sizeof(kinds[0]));
}
// Workspace kinds needing more than a plain member to write.
// Returns 2 for mod and above, 3 for admin and above, 0 for any member.
static int extraWorkspaceWriteLevel(const std::string& kind) {
  if (kind == "user_group" || kind == "workflow_template" ||
      kind == "channel_template") return 2;
  static const char* adminKinds[] = {"bot_app", "outgoing_webhook",
      "custom_profile_field", "org_chart", "guest_access",
      "external_directory", "slash_directory", "import_record"};
  if (extraKindIn(kind, adminKinds, sizeof(adminKinds) / sizeof(adminKinds[0])))
    return 3;
  return 0;
}
static bool extraWorkspaceAdminReadKind(const std::string& kind) {
  static const char* kinds[] = {"external_directory", "guest_access",
      "org_chart", "custom_profile_field", "import_record", "bot_app",
      "outgoing_webhook"};
  return extraKindIn(kind, kinds, sizeof(kinds) / sizeof(kinds[0]));
}
static bool extraOwnerOnlyKind(const std::string& kind) {
  static const char* kinds[] = {"sso_config", "scim_config",
      "ekm_config", "compliance_export", "auth_policy", "audit_stream",
      "file_retention"};
  return extraKindIn(kind, kinds, sizeof(kinds) / sizeof(kinds[0]));
}
static bool extraForgedKind(const std::string& kind) {
  static const char* kinds[] = {"file_share", "file_version",
      "workflow_run", "huddle_recording", "app_home", "bot_button",
      "bot_modal"};
  return extraKindIn(kind, kinds, sizeof(kinds) / sizeof(kinds[0]));
}
// Who may approve a join request into a room: owner/admin, or a mod /
// the channel creator joined to that room.
static bool joinApproverLocked(const User& user, const std::string& room) {
  if (user.banned || user.role == "guest") return false;
  // Org channels: approvers must be in the org, admins included.
  std::string orgId = channelOrgIdLocked(room);
  if (orgId != kDefaultOrgId && !isOrgMemberLocked(orgId, user.id))
    return false;
  if (isAdminOrAbove(user)) return true;
  const Channel* channel = findChannelLocked(room);
  return channel &&
         (user.role == "mod" || channel->createdBy == user.id) &&
         isJoinedRoomLocked(user, room);
}
static std::vector<std::string> sanitizeApiTokenScopes(const Json& data) {
  std::vector<std::string> raw;
  const Json* scopes = data.find("scopes");
  if (scopes && scopes->type == Json::Arr)
    for (auto& item : scopes->arr)
      if (item.type == Json::Str) raw.push_back(item.str);
  std::string single = data.getStr("scope");
  if (!single.empty()) {
    std::string cur;
    for (char c : single) {
      if (c == ' ' || c == ',') {
        if (!cur.empty()) raw.push_back(cur);
        cur.clear();
      } else cur += c;
    }
    if (!cur.empty()) raw.push_back(cur);
  }
  std::vector<std::string> out;
  for (auto& item : raw) {
    std::string scope = toLower(item);
    if ((scope == "read" || scope == "write") &&
        !containsId(out, scope))
      out.push_back(scope);
  }
  if (out.empty()) out.push_back("read");
  return out;
}
static long long capFutureTimeMs(long long value, long long fallbackMs,
                                 long long maxMs) {
  long long now = nowMs();
  if (value <= 0) value = now + fallbackMs;
  if (value > now + maxMs) value = now + maxMs;
  return value;
}
static bool extraData(const Extra& extra, Json& out) {
  JsonParser parser(extra.dataJson);
  if (!parser.parse(out) || out.type != Json::Obj) {
    out = Json::object();
    return false;
  }
  return true;
}
static void jsonRemoveKey(Json& obj, const std::string& key) {
  if (obj.type != Json::Obj) return;
  obj.obj.erase(std::remove_if(obj.obj.begin(), obj.obj.end(),
      [&](const std::pair<std::string, Json>& kv) { return kv.first == key; }),
      obj.obj.end());
}
// Recursive secret stripping for extras data, on read and on write.
// Key names are normalised (lowercase, separators dropped) so
// apiKey, api_key and API-KEY all match.
static bool extraSecretKey(const std::string& rawKey) {
  std::string key;
  for (char c : rawKey) {
    if (c >= 'A' && c <= 'Z') key += char(c - 'A' + 'a');
    else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) key += c;
  }
  static const char* exact[] = {
      "token", "tokenhash", "tokenenc", "secret", "secrethash",
      "codehash", "privatekey", "privatekeyenc", "xenc", "yenc",
      "p256dh", "p256dhenc", "auth", "authenc", "authkey",
      "password", "passwordhash", "passwd", "pwd", "credential",
      "credentials", "credentialsecret", "apikey", "clientsecret",
      "accesstoken", "refreshtoken", "idtoken", "sessiontoken",
      "webhookurl", "webhooktoken", "signingkey", "encryptionkey",
      "masterkey", "totpsecret", "salt", "hash", "csrf", "cookie",
      "authorization", "bearer"};
  for (const char* k : exact) if (key == k) return true;
  auto contains = [&](const char* needle) {
    return key.find(needle) != std::string::npos;
  };
  auto endsWith = [&](const char* suffix) {
    std::string suf(suffix);
    return key.size() > suf.size() &&
           key.compare(key.size() - suf.size(), suf.size(), suf) == 0;
  };
  return contains("password") || contains("secret") ||
         contains("credential") || contains("privatekey") ||
         contains("webhookurl") || endsWith("token") ||
         endsWith("apikey") || endsWith("secretkey");
}
static void stripSecretsRecursive(Json& value, int depth = 0) {
  if (depth > 8) return;
  if (value.type == Json::Obj) {
    value.obj.erase(
        std::remove_if(value.obj.begin(), value.obj.end(),
            [](const std::pair<std::string, Json>& kv) {
              return extraSecretKey(kv.first);
            }),
        value.obj.end());
    for (auto& kv : value.obj) stripSecretsRecursive(kv.second, depth + 1);
  } else if (value.type == Json::Arr) {
    for (auto& item : value.arr) stripSecretsRecursive(item, depth + 1);
  }
}
static Json extraJson(const Extra& extra) {
  Json data;
  extraData(extra, data);
  // Secrets never leave the server, at any nesting depth.
  stripSecretsRecursive(data);
  Json j = Json::object();
  j.set("id", Json::string(extra.id));
  j.set("kind", Json::string(extra.kind));
  j.set("ownerId", Json::string(extra.ownerId));
  j.set("room", Json::string(extra.room));
  j.set("targetId", Json::string(extra.targetId));
  j.set("data", data);
  j.set("created", Json::number(static_cast<double>(extra.created)));
  j.set("updated", Json::number(static_cast<double>(extra.updated)));
  return j;
}
static bool validExtraString(const std::string& s) {
  return s.size() <= 8000 && validUtf8(s) && !hasControl(s, true);
}
static bool validExtraValue(const Json& value, int depth) {
  if (depth > 6) return false;
  switch (value.type) {
    case Json::Null:
    case Json::Bool:
      return true;
    case Json::Num:
      return std::isfinite(value.num);
    case Json::Str:
      return validExtraString(value.str);
    case Json::Arr:
      if (value.arr.size() > 200) return false;
      for (auto& item : value.arr)
        if (!validExtraValue(item, depth + 1)) return false;
      return true;
    case Json::Obj:
      if (value.obj.size() > 200) return false;
      for (auto& kv : value.obj) {
        if (kv.first.size() > 200 || !validUtf8(kv.first) ||
            hasControl(kv.first, false))
          return false;
        if (!validExtraValue(kv.second, depth + 1)) return false;
      }
      return true;
  }
  return false;
}
static bool validExtraDataObject(const Json& data) {
  return data.type == Json::Obj && validExtraValue(data, 1) &&
         jsonStringify(data).size() <= 20000;
}
static bool validExtraTargetId(const std::string& targetId) {
  if (targetId.size() > 80) return false;
  for (char c : targetId) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' ||
              c == ':';
    if (!ok) return false;
  }
  return true;
}
static bool isChannelManagerLocked(const User& user, const std::string& room) {
  for (auto& extra : g_db.extras) {
    if (extra.kind != "channel_manager" || extra.room != room) continue;
    if (extra.targetId == user.id) return true;
    Json data;
    if (extraData(extra, data) && data.getStr("userId") == user.id)
      return true;
  }
  return false;
}
// Caller holds g_dbMutex.
static bool canReadExtraLocked(const User& user, const Extra& extra) {
  int scope = extraScope(extra.kind);
  if (scope == 1) {
    return extra.ownerId == user.id;
  }
  if (scope == 4) {
    if (extraOwnerOnlyKind(extra.kind)) return user.role == "owner";
    return isAdminOrAbove(user);
  }
  if (scope == 3)
    return extraWorkspaceAdminReadKind(extra.kind)
        ? isAdminOrAbove(user) : true;
  if (scope == 2) {
    // Nothing channel scoped leaks outside the channel org.
    std::string orgId = channelOrgIdLocked(extra.room);
    if (orgId != kDefaultOrgId &&
        !isOrgMemberLocked(orgId, user.id) &&
        !(extra.kind == "join_request" && extra.ownerId == user.id))
      return false;
    if (extra.kind == "join_request")
      return extra.ownerId == user.id ||
             joinApproverLocked(user, extra.room);
    if (extra.kind == "message_report")
      return extra.ownerId == user.id || isModOrAbove(user);
    return canAccessRoomLocked(user, extra.room);
  }
  return false;
}
// Caller holds g_dbMutex. Create permission for a kind in a room.
static bool canCreateExtraLocked(const User& user, const std::string& kind,
                                 const std::string& room, int& status,
                                 std::string& error) {
  status = 403;
  error = "You cannot do that.";
  int scope = extraScope(kind);
  if (scope == 0) { status = 400; error = "Kind is not valid."; return false; }
  if (scope == 1) {
    if (kind == "api_token" && user.role == "guest") {
      error = "Guests cannot create API tokens.";
      return false;
    }
    return true;
  }
  if (scope == 4) {
    if (extraOwnerOnlyKind(kind) && user.role != "owner") {
      error = "Workspace owner only.";
      return false;
    }
    if (isAdminOrAbove(user)) return true;
    error = "Admins only.";
    return false;
  }
  if (scope == 3) {
    int level = extraWorkspaceWriteLevel(kind);
    if (level == 3 && !isAdminOrAbove(user)) {
      error = "Admins only.";
      return false;
    }
    if (level == 2 && !isModOrAbove(user)) {
      error = "Mods only.";
      return false;
    }
    if (level == 0 && user.role == "guest") return false;
    return true;
  }
  // Channel scope.
  if (room.empty()) {
    status = 400;
    error = "Room is required.";
    return false;
  }
  if (room.rfind("dm.", 0) == 0) {
    if (!extraDmKind(kind)) {
      status = 400;
      error = "That kind needs a channel.";
      return false;
    }
    if (!canAccessRoomLocked(user, room)) return false;
    if (extraForgedKind(kind) && !isModOrAbove(user)) {
      error = "Only a mod or admin can do that.";
      return false;
    }
    return true;
  }
  const Channel* channel = findChannelLocked(room);
  if (!channel) {
    status = 404;
    error = "Channel not found.";
    return false;
  }
  // Org channels are invisible outside the org, join requests too.
  std::string orgId = channelOrgIdLocked(room);
  if (orgId != kDefaultOrgId && !isOrgMemberLocked(orgId, user.id))
    return false;
  if (kind == "join_request") return true;  // even private, not a member
  if (extraRestrictedChannelKind(kind)) {
    if (user.role != "guest" &&
        (isModOrAbove(user) || channel->createdBy == user.id))
      return true;
    error = "Only mods or the channel creator can do that.";
    return false;
  }
  if (!isJoinedRoomLocked(user, room)) {
    error = "Join the channel to do that.";
    return false;
  }
  return true;
}
// Caller holds g_dbMutex. Update and delete permission for an existing item.
static bool canModifyExtraLocked(const User& user, const Extra& extra,
                                 bool isDelete = false) {
  int scope = extraScope(extra.kind);
  if (scope == 1) {
    if (extra.kind == "api_token" && user.role == "guest" && !isDelete)
      return false;
    return extra.ownerId == user.id;
  }
  if (scope == 4) {
    if (extraOwnerOnlyKind(extra.kind)) return user.role == "owner";
    return isAdminOrAbove(user);
  }
  if (scope == 3) {
    int level = extraWorkspaceWriteLevel(extra.kind);
    if (level == 3) return isAdminOrAbove(user);
    if (level == 2) return isModOrAbove(user);
    return extra.ownerId == user.id || isAdminOrAbove(user);
  }
  if (scope == 2) {
    std::string orgId = channelOrgIdLocked(extra.room);
    if (orgId != kDefaultOrgId &&
        !isOrgMemberLocked(orgId, user.id) &&
        !(extra.kind == "join_request" && extra.ownerId == user.id))
      return false;
    if (extra.kind == "join_request")
      return extra.ownerId == user.id ||
             joinApproverLocked(user, extra.room);
    if (extra.kind == "message_report")
      return extra.ownerId == user.id || isModOrAbove(user);
    if (extraRestrictedChannelKind(extra.kind) ||
        extraForgedKind(extra.kind)) {
      const Channel* channel = findChannelLocked(extra.room);
      return user.role != "guest" &&
             (isModOrAbove(user) ||
              (channel && channel->createdBy == user.id));
    }
    if (extra.kind.rfind("canvas_", 0) == 0 ||
        extra.kind.rfind("list_", 0) == 0 ||
        extra.kind.rfind("clip_", 0) == 0 ||
        extra.kind.rfind("huddle_", 0) == 0) {
      if (isDelete) {
        const Channel* channel = findChannelLocked(extra.room);
        return extra.ownerId == user.id || isModOrAbove(user) ||
               (channel && channel->createdBy == user.id);
      }
      return isJoinedRoomLocked(user, extra.room);
    }
    return extra.ownerId == user.id || isModOrAbove(user);
  }
  return false;
}

// ---- Shared helpers for SCIM, OIDC and per user state ----
// Internal extras kinds (scim_token, scim_group, scim_user, oidc_config,
// oidc_identity, checklist_state, collapsed_state) are not in extraScope,
// so the generic extras API cannot read or write them. They still persist
// in the extras table, encrypted at rest like the rest.
// Caller holds g_dbMutex for every Locked helper here.
static Extra* findExtraLocked(const std::string& kind,
                              const std::string& ownerId,
                              const std::string& targetId) {
  for (auto& extra : g_db.extras)
    if (extra.kind == kind && extra.ownerId == ownerId &&
        extra.targetId == targetId)
      return &extra;
  return nullptr;
}
static Extra* findExtraByKindLocked(const std::string& kind) {
  for (auto& extra : g_db.extras)
    if (extra.kind == kind) return &extra;
  return nullptr;
}
// Creates or updates one extra. Returns its id. Does not save.
static std::string upsertExtraLocked(const std::string& kind,
                                     const std::string& ownerId,
                                     const std::string& room,
                                     const std::string& targetId,
                                     const Json& data) {
  Extra* extra = findExtraLocked(kind, ownerId, targetId);
  if (!extra) {
    Extra fresh;
    fresh.id = makeId("x");
    fresh.kind = kind;
    fresh.ownerId = ownerId;
    fresh.room = room;
    fresh.targetId = targetId;
    fresh.created = fresh.updated = nowMs();
    fresh.dataJson = jsonStringify(data);
    g_db.extras.push_back(fresh);
    return fresh.id;
  }
  extra->room = room;
  extra->dataJson = jsonStringify(data);
  extra->updated = nowMs();
  return extra->id;
}
static std::string isoTimeUtc(long long ms) {
  if (ms <= 0) ms = nowMs();
  std::time_t t = static_cast<std::time_t>(ms / 1000);
  std::tm utc{};
  gmtime_r(&t, &utc);
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc);
  return buf;
}
static std::string urlEncode(const std::string& s) {
  static const char* hex = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : s) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
              c == '~';
    if (ok) out += static_cast<char>(c);
    else {
      out += '%';
      out += hex[c >> 4];
      out += hex[c & 15];
    }
  }
  return out;
}
static std::string formEncode(
    const std::vector<std::pair<std::string, std::string>>& fields) {
  std::string out;
  for (size_t i = 0; i < fields.size(); i++) {
    if (i) out += '&';
    out += urlEncode(fields[i].first) + "=" + urlEncode(fields[i].second);
  }
  return out;
}
// Removes a user and their traces. Messages stay, shown as deleted user.
// Caller holds g_dbMutex and saves. promoteOwner is for self delete.
static void deleteUserLocked(const std::string& userId, bool promoteOwner) {
  bool wasOwner = false;
  for (auto& u : g_db.users)
    if (u.id == userId) wasOwner = u.role == "owner";
  for (auto& m : g_db.messages) {
    if (m.authorId == userId) {
      m.authorId = "u_deleted";
      m.webhookName = "Deleted user";
    }
    for (auto it = m.reactions.begin(); it != m.reactions.end();) {
      it->second.erase(std::remove(it->second.begin(), it->second.end(),
                                   userId), it->second.end());
      if (it->second.empty()) it = m.reactions.erase(it);
      else ++it;
    }
    for (auto& option : m.pollOptions)
      option.votes.erase(std::remove(option.votes.begin(),
                                     option.votes.end(), userId),
                         option.votes.end());
    m.seenBy.erase(std::remove(m.seenBy.begin(), m.seenBy.end(), userId),
                   m.seenBy.end());
  }
  for (auto& c : g_db.channels)
    c.members.erase(std::remove(c.members.begin(), c.members.end(), userId),
                    c.members.end());
  for (auto it = g_db.sessions.begin(); it != g_db.sessions.end();)
    it = it->second.userId == userId ? g_db.sessions.erase(it)
                                     : std::next(it);
  g_db.reads.erase(userId);
  auto dropUser = [&](auto& list) {
    list.erase(std::remove_if(list.begin(), list.end(),
        [&](const auto& item) { return item.userId == userId; }),
        list.end());
  };
  dropUser(g_db.reminders); dropUser(g_db.scheduled);
  dropUser(g_db.drafts); dropUser(g_db.roomPrefs);
  dropUser(g_db.threadFollows); dropUser(g_db.keywordAlerts);
  dropUser(g_db.savedSearches); dropUser(g_db.loginHistory);
  g_db.extras.erase(std::remove_if(g_db.extras.begin(), g_db.extras.end(),
      [&](const Extra& e) { return e.ownerId == userId; }),
      g_db.extras.end());
  // Take the user out of SCIM groups and user groups too.
  for (auto& extra : g_db.extras) {
    if (extra.kind != "scim_group" && extra.kind != "user_group") continue;
    Json data;
    if (!extraData(extra, data)) continue;
    const Json* members = data.find("members");
    if (!members || members->type != Json::Arr) continue;
    Json kept = Json::array();
    bool changed = false;
    for (auto& member : members->arr) {
      if (member.type == Json::Str && member.str == userId) {
        changed = true;
        continue;
      }
      kept.arr.push_back(member);
    }
    if (changed) {
      data.set("members", kept);
      extra.dataJson = jsonStringify(data);
      extra.updated = nowMs();
    }
  }
  g_db.blocks.erase(std::remove_if(g_db.blocks.begin(), g_db.blocks.end(),
      [&](const PairRel& r) {
        return r.userId == userId || r.targetId == userId;
      }), g_db.blocks.end());
  g_db.userMutes.erase(std::remove_if(g_db.userMutes.begin(),
      g_db.userMutes.end(), [&](const PairRel& r) {
        return r.userId == userId || r.targetId == userId;
      }), g_db.userMutes.end());
  g_db.users.erase(std::remove_if(g_db.users.begin(), g_db.users.end(),
      [&](const User& u) { return u.id == userId; }), g_db.users.end());
  if (promoteOwner && wasOwner) {
    bool anyOwner = false;
    for (auto& u : g_db.users) if (u.role == "owner" && !u.bot) anyOwner = true;
    if (!anyOwner)
      for (auto& u : g_db.users)
        if (!u.bot) { u.role = "owner"; syncAdminFlag(u); break; }
  }
}

// Workflow execution. Caller holds g_dbMutex and broadcasts the generated
// messages after dropping the lock.
struct GeneratedMsg {
  std::string room;
  Json decorated;
};
static const char* WORKFLOW_MARKER = "[workflow] ";
static bool runWorkflowStepsLocked(Extra workflow, User runner,
                                   std::vector<GeneratedMsg>& generated,
                                   int& ran, std::string& error) {
  ran = 0;
  error = "Workflow is not valid.";
  Json data;
  if (!extraData(workflow, data)) return false;
  Json stepsHolder = Json::array();
  const Json* steps = data.find("steps");
  if (!steps || steps->type != Json::Arr || steps->arr.empty()) {
    // Panel shape: stepMessage / stepDmUser+stepDmText / stepTask.
    if (!trim(data.getStr("stepMessage")).empty()) {
      Json st = Json::object();
      st.set("type", Json::string("post_message"));
      st.set("text", Json::string(data.getStr("stepMessage")));
      stepsHolder.arr.push_back(st);
    }
    if (!data.getStr("stepDmUser").empty()) {
      Json st = Json::object();
      st.set("type", Json::string("send_dm"));
      st.set("userId", Json::string(data.getStr("stepDmUser")));
      st.set("text", Json::string(data.getStr("stepDmText")));
      stepsHolder.arr.push_back(st);
    }
    if (!trim(data.getStr("stepTask")).empty()) {
      Json st = Json::object();
      st.set("type", Json::string("create_task"));
      st.set("title", Json::string(data.getStr("stepTask")));
      stepsHolder.arr.push_back(st);
    }
    steps = &stepsHolder;
  }
  if (steps->arr.empty() || steps->arr.size() > 10) {
    error = "Workflow needs 1 to 10 steps.";
    return false;
  }
  struct Plan {
    std::string type, room, userId, text, title;
  };
  std::vector<Plan> plans;
  for (auto& step : steps->arr) {
    if (step.type != Json::Obj) return false;
    Plan plan;
    plan.type = step.getStr("type");
    if (plan.type == "message") plan.type = "post_message";
    if (plan.type == "dm") plan.type = "send_dm";
    if (plan.type == "task") plan.type = "create_task";
    plan.room = step.getStr("room", workflow.room);
    if (plan.room.empty()) plan.room = workflow.room;
    plan.userId = step.getStr("userId");
    plan.text = trim(step.getStr("text"));
    plan.title = trim(step.getStr("title", plan.text));
    if (plan.type == "post_message") {
      if (plan.room.empty() || !validRoomId(plan.room) ||
          plan.text.empty() || plan.text.size() > 3900 ||
          hasControl(plan.text, true) || !validUtf8(plan.text)) {
        error = "Workflow step is not valid.";
        return false;
      }
      if (!canPostRoomLocked(runner, plan.room)) {
        error = "Workflow cannot post in that room.";
        return false;
      }
      int blockStatus = 403;
      std::string reason =
          postBlockReasonLocked(runner, plan.room, plan.text, blockStatus);
      if (!reason.empty()) { error = reason; return false; }
    } else if (plan.type == "send_dm") {
      const User* target = findUserLocked(plan.userId);
      if (!target || target->bot || plan.text.empty() ||
          plan.text.size() > 3900 || hasControl(plan.text, true) ||
          !validUtf8(plan.text)) {
        error = "Workflow step is not valid.";
        return false;
      }
      plan.room = dmRoomId(runner.id, plan.userId);
      int blockStatus = 403;
      std::string reason =
          postBlockReasonLocked(runner, plan.room, plan.text, blockStatus);
      if (!reason.empty()) { error = reason; return false; }
    } else if (plan.type == "create_task") {
      if (plan.title.empty() || plan.title.size() > 300 ||
          hasControl(plan.title, true) || !validUtf8(plan.title)) {
        error = "Workflow step is not valid.";
        return false;
      }
      if (!plan.room.empty() &&
          (!validRoomId(plan.room) || !canPostRoomLocked(runner, plan.room))) {
        error = "Workflow cannot use that room.";
        return false;
      }
    } else {
      error = "Workflow step type is not valid.";
      return false;
    }
    plans.push_back(plan);
  }
  for (auto& plan : plans) {
    if (plan.type == "post_message" || plan.type == "send_dm") {
      Message msg;
      msg.id = makeId("m");
      msg.room = plan.room;
      msg.authorId = runner.id;
      msg.text = std::string(WORKFLOW_MARKER) + plan.text;
      msg.ts = nowMs();
      g_db.messages.push_back(msg);
      GeneratedMsg out;
      out.room = plan.room;
      out.decorated = decorateMessageLocked(g_db.messages.back(), runner.id);
      generated.push_back(out);
    } else if (plan.type == "create_task") {
      Extra item;
      item.id = makeId("x");
      item.kind = "list_item";
      item.ownerId = runner.id;
      item.room = plan.room;
      Json itemData = Json::object();
      itemData.set("title", Json::string(plan.title));
      itemData.set("done", Json::boolean(false));
      itemData.set("status", Json::string("todo"));
      itemData.set("workflowId", Json::string(workflow.id));
      item.dataJson = jsonStringify(itemData);
      item.created = item.updated = nowMs();
      g_db.extras.push_back(item);
      if (!plan.room.empty() && plan.room.rfind("dm.", 0) != 0 &&
          findChannelLocked(plan.room)) {
        TaskItem task;
        task.id = makeId("task");
        task.channelId = plan.room;
        task.title = plan.title;
        task.createdBy = runner.id;
        task.created = nowMs();
        g_db.tasks.push_back(task);
      }
    }
    ran++;
  }
  return true;
}
// Last keyword or scheduled run per workflow, for pacing. Guarded by
// g_dbMutex like the other pacing maps.
static std::map<std::string, long long> g_workflowLastRunAt;

// Huddles: in-memory only, room to participants.
struct HuddleParticipant {
  std::string userId;
  bool muted = false;
  bool sharing = false;
  long long joinedAt = 0;
};
static std::mutex g_huddleMutex;
static std::map<std::string, std::vector<HuddleParticipant>> g_huddles;
static Json huddleParticipantsJson(
    const std::vector<HuddleParticipant>& participants) {
  Json list = Json::array();
  for (auto& p : participants) {
    Json j = Json::object();
    j.set("userId", Json::string(p.userId));
    j.set("muted", Json::boolean(p.muted));
    j.set("sharing", Json::boolean(p.sharing));
    j.set("joinedAt", Json::number(static_cast<double>(p.joinedAt)));
    list.arr.push_back(j);
  }
  return list;
}
static std::vector<HuddleParticipant> huddleSnapshot(const std::string& room) {
  std::lock_guard<std::mutex> lock(g_huddleMutex);
  auto it = g_huddles.find(room);
  return it == g_huddles.end() ? std::vector<HuddleParticipant>()
                               : it->second;
}

// Slow mode and autoreply pacing. Only touched while holding g_dbMutex.
static std::map<std::string, long long> g_lastPostAt;
static std::map<std::string, long long> g_lastAutoreplyAt;
// Returns "" when posting is allowed, else the error text. Sets status.
static std::string postBlockReasonLocked(const User& user,
                                         const std::string& room,
                                         const std::string& text,
                                         int& status) {
  status = 403;
  if (user.banned) return "You are banned.";
  if (user.timeoutUntil > nowMs()) return "You are timed out.";
  if (room.rfind("dm.", 0) == 0) {
    auto audience = dmAudience(room);
    if (audience.size() == 2) {
      std::string other = audience[0] == user.id ? audience[1] : audience[0];
      if (other != user.id && other != "u_hacko" &&
          eitherBlockedLocked(user.id, other))
        return "You cannot message this user.";
      const User* otherUser = findUserLocked(other);
      if (otherUser && otherUser->banned)
        return "You cannot message this user.";
    }
  }
  const Channel* channel = findChannelLocked(room);
  if (channel && channel->readOnly && !isModOrAbove(user))
    return "This channel is read only.";
  if (!text.empty() && containsWordFilteredLocked(text)) {
    status = 400;
    return "That message contains a blocked word.";
  }
  if (channel && !text.empty()) {
    // Channel rules stored as extras: broadcast mentions, DLP keywords
    // and moderation limits.
    std::string lower = toLower(text);
    bool broadcastMention =
        lower.find("@channel") != std::string::npos ||
        lower.find("@here") != std::string::npos ||
        lower.find("@everyone") != std::string::npos;
    for (auto& extra : g_db.extras) {
      if (extra.room != room) continue;
      if (extra.kind != "posting_permission" && extra.kind != "dlp_rule" &&
          extra.kind != "moderation_rule" &&
          extra.kind != "channel_permission")
        continue;
      Json data;
      if (!extraData(extra, data)) continue;
      if (extra.kind == "posting_permission") {
        std::string whoPost = data.getStr("whoCanPost");
        if ((whoPost == "mods" && !isModOrAbove(user) &&
             !isChannelManagerLocked(user, room)) ||
            (whoPost == "managers" && !isModOrAbove(user) &&
             !isChannelManagerLocked(user, room))) {
          status = 403;
          return "You cannot post in this channel.";
        }
        std::string whoBroadcast = data.getStr("whoCanBroadcast",
                                               data.getStr("broadcast"));
        if (broadcastMention &&
            (whoBroadcast == "nobody" ||
             (whoBroadcast == "mods" && !isModOrAbove(user) &&
              !isChannelManagerLocked(user, room)))) {
          status = 403;
          return "Only mods can mention the whole channel here.";
        }
      }
      if (extra.kind == "channel_permission") {
        std::string group = toLower(data.getStr("group"));
        bool mine = (group == "members" && user.role == "member") ||
                    (group == "guests" && user.role == "guest") ||
                    (group == "mods" && user.role == "mod") ||
                    (group == "admins" && isAdminOrAbove(user));
        const Json* canPost = data.find("canPost");
        if (mine && canPost && canPost->type == Json::Bool &&
            !canPost->b && !isAdminOrAbove(user)) {
          status = 403;
          return "You cannot post in this channel.";
        }
      }
      if (extra.kind == "dlp_rule") {
        std::string keyword = toLower(trim(data.getStr("keyword", data.getStr("pattern", data.getStr("rule")))));
        if (!keyword.empty() && lower.find(keyword) != std::string::npos) {
          auditDetail("dlp_blocked", "user=" + user.username + " room=" + room);
          status = 400;
          return "That message was blocked by a data loss prevention rule.";
        }
      }
      if (extra.kind == "moderation_rule") {
        const Json* caps = data.find("maxCapsPercent");
        if (caps && caps->type == Json::Num && caps->num > 0) {
          long long letters = 0, upper = 0;
          for (char c : text) {
            if (c >= 'a' && c <= 'z') letters++;
            else if (c >= 'A' && c <= 'Z') { letters++; upper++; }
          }
          if (letters >= 5 &&
              upper * 100 > static_cast<long long>(caps->num) * letters) {
            status = 400;
            return "That message has too many capital letters.";
          }
        }
        if (data.getBool("blockLinks") &&
            (lower.find("http://") != std::string::npos ||
             lower.find("https://") != std::string::npos ||
             lower.find("www.") != std::string::npos)) {
          status = 400;
          return "Links are not allowed in this channel.";
        }
      }
    }
  }
  if (channel && channel->slowModeSec > 0 && !isModOrAbove(user)) {
    auto it = g_lastPostAt.find(user.id + "|" + room);
    if (it != g_lastPostAt.end() &&
        nowMs() - it->second < channel->slowModeSec * 1000) {
      status = 429;
      return "Slow mode is on. Wait a bit before posting again.";
    }
  }
  return "";
}
static void notePostedLocked(const User& user, const std::string& room) {
  g_lastPostAt[user.id + "|" + room] = nowMs();
}
static Json publicUserLocked(const User& u, const std::set<std::string>& online,
                             const std::string& viewerId = "") {
  Json j = Json::object();
  j.set("id", Json::string(u.id));
  j.set("username", Json::string(u.username));
  j.set("displayName", Json::string(u.displayName.empty() ? u.username : u.displayName));
  j.set("status", Json::string(u.status));
  j.set("bot", Json::boolean(u.bot));
  j.set("online", Json::boolean(u.bot || online.count(u.id) > 0));
  j.set("admin", Json::boolean(u.admin || u.role == "owner" ||
                               u.role == "admin"));
  j.set("owner", Json::boolean(u.role == "owner"));
  j.set("bio", Json::string(u.bio));
  j.set("timezone", Json::string(u.timezone));
  j.set("dnd", Json::boolean(u.dnd));
  j.set("statusEmoji", Json::string(u.statusEmoji));
  j.set("avatarColor", Json::string(u.avatarColor));
  j.set("lastSeen", Json::number(static_cast<double>(u.lastSeen)));
  j.set("pronouns", Json::string(u.pronouns));
  j.set("links", strListJson(u.links));
  j.set("presence", Json::string(u.bot ? "online" : u.presence));
  j.set("role", Json::string(u.role));
  j.set("banned", Json::boolean(u.banned));
  j.set("timeoutUntil", Json::number(static_cast<double>(u.timeoutUntil)));
  if (viewerId == u.id) {
    j.set("email", Json::string(u.email));
    j.set("totpEnabled", Json::boolean(u.totpEnabled));
    // Only the account itself gets its saved theme.
    j.set("theme", Json::string(themeForLocked(u.id)));
  } else {
    j.set("theme", Json::string(""));
  }
  return j;
}
static Json decorateMessageLocked(const Message& m, const std::string& viewerId = "") {
  const User* author = findUserLocked(m.authorId);
  int replies = 0;
  for (auto& other : g_db.messages)
    if (other.parentId == m.id && !other.deleted) replies++;
  Json j = Json::object();
  j.set("id", Json::string(m.id));
  j.set("room", Json::string(m.room));
  j.set("authorId", Json::string(m.authorId));
  j.set("author", Json::string(!m.webhookName.empty() ? m.webhookName
                                : (author ? author->displayName : "unknown")));
  j.set("text", Json::string(m.deleted ? "" : m.text));
  j.set("ts", Json::number(static_cast<double>(m.ts)));
  j.set("edited", Json::boolean(m.edited));
  j.set("deleted", Json::boolean(m.deleted));
  j.set("parentId", m.parentId.empty() ? Json() : Json::string(m.parentId));
  Json reactions = Json::object();
  for (auto& kv : m.reactions) reactions.set(kv.first, strListJson(kv.second));
  j.set("reactions", reactions);
  j.set("replyCount", Json::number(replies));
  j.set("type", Json::string(m.type));
  j.set("attachments", m.deleted ? Json::array() : attachmentsJson(m.attachments));
  if (m.type == "poll" && !m.deleted) {
    Json poll = Json::object();
    poll.set("question", Json::string(m.pollQuestion));
    Json options = Json::array();
    for (auto& o : m.pollOptions) {
      Json oj = Json::object();
      oj.set("text", Json::string(o.text));
      oj.set("votes", m.pollAnonymous ? Json::array() : strListJson(o.votes));
      oj.set("count", Json::number(static_cast<double>(o.votes.size())));
      options.arr.push_back(oj);
    }
    poll.set("options", options);
    poll.set("anonymous", Json::boolean(m.pollAnonymous));
    poll.set("multiple", Json::boolean(m.pollMultiple));
    poll.set("closed", Json::boolean(m.pollClosed));
    j.set("poll", poll);
  } else {
    j.set("poll", Json());
  }
  j.set("pinned", Json::boolean(m.pinned));
  if (m.hasForward && !m.deleted) {
    Json fwd = Json::object();
    fwd.set("room", Json::string(m.forwardedRoom));
    fwd.set("authorName", Json::string(m.forwardedAuthor));
    j.set("forwardedFrom", fwd);
  } else {
    j.set("forwardedFrom", Json());
  }
  j.set("seenBy", strListJson(m.seenBy));
  j.set("webhookName", Json::string(m.webhookName));
  bool saved = false;
  if (!viewerId.empty()) {
    const User* viewer = findUserLocked(viewerId);
    if (viewer) saved = containsId(viewer->savedMessageIds, m.id);
  }
  j.set("saved", Json::boolean(saved));
  j.set("quoteId", m.quoteId.empty() ? Json() : Json::string(m.quoteId));
  Json quote;
  if (!m.quoteId.empty() && !m.deleted) {
    for (auto& other : g_db.messages) {
      if (other.id != m.quoteId) continue;
      const User* quotedAuthor = findUserLocked(other.authorId);
      quote = Json::object();
      quote.set("id", Json::string(other.id));
      quote.set("authorId", Json::string(other.authorId));
      quote.set("author", Json::string(
          !other.webhookName.empty() ? other.webhookName
          : (quotedAuthor ? quotedAuthor->displayName : "unknown")));
      std::string snippet = other.deleted ? "" : other.text;
      if (snippet.size() > 200) snippet = snippet.substr(0, 200);
      quote.set("text", Json::string(snippet));
      break;
    }
  }
  j.set("quote", quote);
  j.set("editCount", Json::number(static_cast<double>(m.editHistory.size())));
  return j;
}
static long long unreadCountLocked(const User& user, const std::string& room) {
  long long lastRead = 0;
  auto it = g_db.reads.find(user.id);
  if (it != g_db.reads.end()) {
    auto r = it->second.find(room);
    if (r != it->second.end()) lastRead = r->second;
  }
  long long count = 0;
  for (auto& m : g_db.messages)
    if (m.room == room && m.parentId.empty() && !m.deleted &&
        m.authorId != user.id && m.ts > lastRead) count++;
  return count;
}
static long long unreadMentionsLocked(const User& user, const std::string& room) {
  long long lastRead = 0;
  auto it = g_db.reads.find(user.id);
  if (it != g_db.reads.end()) {
    auto r = it->second.find(room);
    if (r != it->second.end()) lastRead = r->second;
  }
  std::string needle = "@" + user.username;
  long long count = 0;
  for (auto& m : g_db.messages)
    if (m.room == room && m.parentId.empty() && !m.deleted &&
        m.authorId != user.id && m.ts > lastRead &&
        !authorHiddenLocked(user.id, m.authorId) &&
        toLower(m.text).find(needle) != std::string::npos) count++;
  return count;
}
static std::string dmRoomId(const std::string& a, const std::string& b) {
  return a < b ? "dm." + a + "." + b : "dm." + b + "." + a;
}
static Json channelJsonLocked(const Channel& c, const User& user) {
  Json j = Json::object();
  j.set("id", Json::string(c.id)); j.set("name", Json::string(c.name));
  j.set("orgId", Json::string(channelOrgIdLocked(c.id)));
  j.set("topic", Json::string(c.topic)); j.set("createdBy", Json::string(c.createdBy));
  j.set("created", Json::number(static_cast<double>(c.created)));
  j.set("private", Json::boolean(c.isPrivate));
  j.set("archived", Json::boolean(c.archived));
  std::vector<std::string> members = effectiveMembersLocked(c);
  j.set("members", strListJson(members));
  j.set("memberCount", Json::number(static_cast<double>(members.size())));
  j.set("joined", Json::boolean(isChannelMemberLocked(c, user.id)));
  j.set("unread", Json::number(static_cast<double>(unreadCountLocked(user, c.id))));
  j.set("mentions", Json::number(static_cast<double>(unreadMentionsLocked(user, c.id))));
  long long pinned = 0;
  for (auto& m : g_db.messages)
    if (m.room == c.id && m.pinned && !m.deleted) pinned++;
  j.set("pinnedCount", Json::number(static_cast<double>(pinned)));
  j.set("description", Json::string(c.description));
  j.set("category", Json::string(c.category));
  j.set("slowModeSec", Json::number(static_cast<double>(c.slowModeSec)));
  j.set("readOnly", Json::boolean(c.readOnly));
  const RoomPref* pref = roomPrefLocked(user.id, c.id);
  j.set("muted", Json::boolean(pref && pref->muted));
  j.set("notifyLevel", Json::string(pref ? pref->notifyLevel : "all"));
  j.set("starred", Json::boolean(pref && pref->starred));
  return j;
}
static Json reminderJson(const Reminder& r) {
  Json j = Json::object();
  j.set("id", Json::string(r.id));
  j.set("messageId", Json::string(r.messageId));
  j.set("room", Json::string(r.room));
  j.set("text", Json::string(r.text));
  j.set("fireAt", Json::number(static_cast<double>(r.fireAt)));
  j.set("done", Json::boolean(r.done));
  j.set("repeatSec", Json::number(static_cast<double>(r.repeatSec)));
  return j;
}
static Json scheduledJson(const Scheduled& s) {
  Json j = Json::object();
  j.set("id", Json::string(s.id));
  j.set("room", Json::string(s.room));
  j.set("text", Json::string(s.text));
  j.set("parentId", s.parentId.empty() ? Json() : Json::string(s.parentId));
  j.set("sendAt", Json::number(static_cast<double>(s.sendAt)));
  j.set("attachments", attachmentsJson(s.attachments));
  j.set("repeatSec", Json::number(static_cast<double>(s.repeatSec)));
  return j;
}
// Admin toggle wins over the HACKO_INVITE_ONLY env default.
static bool inviteOnlyEffectiveLocked() {
  if (g_db.workspaceInviteOnlySet) return g_db.workspaceInviteOnly;
  const char* v = std::getenv("HACKO_INVITE_ONLY");
  if (!v) return false;
  std::string s = toLower(trim(v));
  return s == "1" || s == "true" || s == "yes" || s == "on";
}
static Json workspaceJsonLocked() {
  Json j = Json::object();
  j.set("name", Json::string(g_db.workspaceName));
  j.set("icon", Json::string(g_db.workspaceIcon));
  j.set("welcomeMessage", Json::string(g_db.workspaceWelcome));
  j.set("inviteOnly", Json::boolean(inviteOnlyEffectiveLocked()));
  return j;
}
static Json stateForLocked(const User& user) {
  ensureOrgsLocked();
  auto online = onlineUsers();
  Json root = Json::object();
  root.set("me", publicUserLocked(user, online, user.id));
  Json orgs = Json::array();
  for (auto& org : loadOrgsLocked())
    if (orgHasMember(org, user.id))
      orgs.arr.push_back(orgJsonLocked(org, user, true));
  root.set("orgs", orgs);
  Json users = Json::array();
  for (auto& u : g_db.users) users.arr.push_back(publicUserLocked(u, online, user.id));
  root.set("users", users);
  Json channels = Json::array();
  for (auto& c : g_db.channels) {
    if (!canSeeChannelLocked(user, c)) continue;
    channels.arr.push_back(channelJsonLocked(c, user));
  }
  root.set("channels", channels);
  Json dmUnread = Json::object();
  {
    // One pass over messages, not one scan per user.
    std::map<std::string, long long> counts;
    auto readsIt = g_db.reads.find(user.id);
    for (auto& m : g_db.messages) {
      if (m.parentId.size() || m.deleted ||
          m.authorId == user.id) continue;
      auto parts = dmAudience(m.room);
      if (parts.size() != 2) continue;
      if (parts[0] != user.id && parts[1] != user.id) continue;
      long long lastRead = 0;
      if (readsIt != g_db.reads.end()) {
        auto r = readsIt->second.find(m.room);
        if (r != readsIt->second.end()) lastRead = r->second;
      }
      if (m.ts > lastRead) counts[m.authorId]++;
    }
    for (auto& kv : counts)
      dmUnread.set(kv.first,
                   Json::number(static_cast<double>(kv.second)));
  }
  root.set("dmUnread", dmUnread);
  root.set("saved", strListJson(user.savedMessageIds));
  Json reminders = Json::array();
  for (auto& r : g_db.reminders)
    if (r.userId == user.id && !r.done) reminders.arr.push_back(reminderJson(r));
  root.set("reminders", reminders);
  Json scheduled = Json::array();
  for (auto& s : g_db.scheduled)
    if (s.userId == user.id) scheduled.arr.push_back(scheduledJson(s));
  root.set("scheduled", scheduled);
  root.set("workspace", workspaceJsonLocked());
  Json prefs = Json::array();
  Json dmPrefs = Json::object();
  for (auto& pref : g_db.roomPrefs) {
    if (pref.userId != user.id) continue;
    Json pj = Json::object();
    pj.set("room", Json::string(pref.room));
    pj.set("muted", Json::boolean(pref.muted));
    pj.set("notifyLevel", Json::string(pref.notifyLevel));
    pj.set("starred", Json::boolean(pref.starred));
    prefs.arr.push_back(pj);
    if (pref.room.rfind("dm.", 0) == 0) {
      auto parts = dmAudience(pref.room);
      std::string other = parts.size() == 2
          ? (parts[0] == user.id ? parts[1] : parts[0]) : "";
      if (!other.empty()) dmPrefs.set(other, pj);
    }
  }
  root.set("roomPrefs", prefs);
  root.set("dmPrefs", dmPrefs);
  Json blocks = Json::array();
  for (auto& r : g_db.blocks)
    if (r.userId == user.id) blocks.arr.push_back(Json::string(r.targetId));
  root.set("blocks", blocks);
  Json mutedUsers = Json::array();
  for (auto& r : g_db.userMutes)
    if (r.userId == user.id) mutedUsers.arr.push_back(Json::string(r.targetId));
  root.set("mutedUsers", mutedUsers);
  return root;
}
// Caller holds g_dbMutex.
static void touchLastSeenLocked(const std::string& userId, bool save) {
  User* u = findUserMutLocked(userId);
  if (!u) return;
  long long now = nowMs();
  if (now - u->lastSeen < 30000 && !save) return;
  u->lastSeen = now;
  if (save) saveDbLocked();
}

// HTTP layer.
struct Request {
  std::string method, path, query, version, ip, body;
  std::map<std::string, std::string> headers;
  std::map<std::string, std::string> cookies;
  std::string header(const std::string& name) const {
    auto it = headers.find(name);
    return it == headers.end() ? "" : it->second;
  }
  std::string cookie(const std::string& name) const {
    auto it = cookies.find(name);
    return it == cookies.end() ? "" : it->second;
  }
};
// Public origin behind a proxy or tunnel (Cloudflare quick tunnel,
// Caddy). HACKO_PUBLIC_URL is the canonical issuer when set.
// Otherwise the origin the browser actually used is worked out from
// X-Forwarded-Proto and X-Forwarded-Host, falling back to Host.
// Forwarded headers are trusted by default so a tunnel works with no
// setup. Set HACKO_TRUST_PROXY=0 when Hacko is reached directly, so
// clients cannot spoof them.
static bool trustProxy(const std::string& peerIp = "") {
  const char* value = std::getenv("HACKO_TRUST_PROXY");
  if (value) {
    std::string v = toLower(trim(value));
    if (v == "0" || v == "false" || v == "no" || v == "off")
      return false;
    if (v == "1" || v == "true" || v == "yes" || v == "on")
      return true;
  }
  // Default: forwarded headers only from a loopback or
  // private peer, the tunnel and local proxy shape. Direct
  // public clients cannot spoof their address.
  return isPrivateIp(peerIp);
}
static std::string firstHeaderValue(const std::string& value) {
  size_t comma = value.find(',');
  return trim(comma == std::string::npos ? value
                                         : value.substr(0, comma));
}
static std::string validHostHeader(const std::string& host,
                                   const std::string& proto) {
  if (host.empty() || host.size() > 255) return "";
  hc::Url url;
  if (!hc::parseUrl(proto + "://" + host + "/", url)) return "";
  if (!url.hostIsIpv6 && url.host.find(':') != std::string::npos)
    return "";
  auto alnum = [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
  };
  if (url.host.empty() || !alnum(url.host.front()) ||
      !alnum(url.host.back()))
    return "";
  return toLower(url.authority());
}
static std::string publicOrigin() {
  const char* configured = std::getenv("HACKO_PUBLIC_URL");
  if (!configured || !*configured)
    configured = std::getenv("HACKO_ISSUER_URL");
  if (!configured || !*configured) return "";
  hc::Url url;
  if (!hc::parseUrl(trim(configured), url) || url.path != "/")
    return "";
  return url.scheme + "://" + toLower(url.authority());
}
static std::string requestOrigin(const Request& req) {
  std::string proto = "http";
  std::string forwarded = trustProxy(req.ip)
      ? toLower(firstHeaderValue(req.header("x-forwarded-proto"))) : "";
  if (forwarded == "https" || forwarded == "http") proto = forwarded;
  else if (g_cookieSecure) proto = "https";
  std::string host = trustProxy(req.ip)
      ? validHostHeader(firstHeaderValue(req.header("x-forwarded-host")),
                        proto)
      : "";
  if (host.empty()) host = validHostHeader(trim(req.header("host")), proto);
  return proto + "://" + (host.empty() ? "localhost:3000" : host);
}
static bool requestSecure(const Request& req) {
  return g_cookieSecure ||
         requestOrigin(req).rfind("https://", 0) == 0;
}
// Set per connection in handleConnection. Cookie helpers have no
// request of their own, and each connection runs on its own thread.
static thread_local bool g_requestSecure = false;
static std::string clientIp(const Request& req) {
  std::string fallback = req.ip;
  if (fallback.rfind("::ffff:", 0) == 0) fallback = fallback.substr(7);
  if (!trustProxy(req.ip)) return fallback;
  for (const char* name : {"cf-connecting-ip", "x-forwarded-for"}) {
    std::string value = firstHeaderValue(req.header(name));
    if (value.rfind("::ffff:", 0) == 0) value = value.substr(7);
    unsigned char buf[16];
    if (inet_pton(AF_INET, value.c_str(), buf) == 1 ||
        inet_pton(AF_INET6, value.c_str(), buf) == 1)
      return toLower(value);
  }
  return fallback;
}
struct Response {
  int status = 200;
  std::string body;
  std::string contentType = "application/json; charset=utf-8";
  std::vector<std::pair<std::string, std::string>> headers;
  bool isSse = false;
  std::string sseUserId;
  bool isWs = false;
  std::string wsUserId, wsRoom, wsCallId;
  std::string cspOverride;
  std::string cacheOverride;
};
static Response jsonResponse(int status, const Json& body) {
  Response r;
  r.status = status;
  r.body = jsonStringify(body);
  return r;
}
static Response errorResponse(int status, const std::string& message) {
  Json j = Json::object();
  j.set("error", Json::string(message));
  return jsonResponse(status, j);
}
static std::string statusText(int status) {
  switch (status) {
    case 200: return "OK"; case 201: return "Created";
    case 204: return "No Content"; case 302: return "Found";
    case 400: return "Bad Request"; case 401: return "Unauthorized";
    case 403: return "Forbidden"; case 404: return "Not Found";
    case 405: return "Method Not Allowed"; case 409: return "Conflict";
    case 413: return "Payload Too Large"; case 415: return "Unsupported Media Type";
    case 429: return "Too Many Requests"; case 431: return "Request Header Fields Too Large";
    case 502: return "Bad Gateway";
    default: return "Internal Server Error";
  }
}
static std::vector<std::pair<std::string, std::string>> securityHeaders(
    bool api, const std::string& cspOverride = "",
    const std::string& cacheOverride = "") {
  std::vector<std::pair<std::string, std::string>> h = {
      {"Content-Security-Policy",
       cspOverride.empty()
           ? "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
             "connect-src 'self'; media-src 'self' blob:; font-src 'self'; object-src 'none'; base-uri 'none'; "
             "form-action 'self'; frame-ancestors 'none'"
           : cspOverride},
      {"X-Content-Type-Options", "nosniff"},
      {"X-Frame-Options", "DENY"},
      {"Referrer-Policy", "no-referrer"},
      {"Permissions-Policy", "camera=(self), microphone=(self), display-capture=(self), autoplay=(self), geolocation=(), payment=()"},
      {"Cross-Origin-Opener-Policy", "same-origin"},
      {"Cross-Origin-Resource-Policy", "same-origin"},
      {"X-Permitted-Cross-Domain-Policies", "none"}};
  if (g_cookieSecure || g_requestSecure)
    h.emplace_back("Strict-Transport-Security",
                   "max-age=31536000; includeSubDomains");
  if (!cacheOverride.empty()) h.emplace_back("Cache-Control", cacheOverride);
  else if (api) h.emplace_back("Cache-Control", "no-store");
  return h;
}
static bool writeResponse(int fd, const Request& req, const Response& res) {
  bool api = req.path.rfind("/api/", 0) == 0 ||
             req.path.rfind("/scim/", 0) == 0 ||
             req.path.rfind("/oauth/", 0) == 0 ||
             req.path.rfind("/.well-known/", 0) == 0;
  std::ostringstream out;
  out << "HTTP/1.1 " << res.status << " " << statusText(res.status) << "\r\n";
  out << "Content-Type: " << res.contentType << "\r\n";
  out << "Content-Length: " << res.body.size() << "\r\n";
  out << "Connection: close\r\n";
  out << "Server: Hacko\r\n";
  for (auto& h : securityHeaders(api, res.cspOverride, res.cacheOverride))
    out << h.first << ": " << h.second << "\r\n";
  if (!api && res.cacheOverride.empty()) out << "Cache-Control: no-cache\r\n";
  for (auto& h : res.headers) out << h.first << ": " << h.second << "\r\n";
  if (api) {
    out << "X-RateLimit-Limit: 900\r\n";
    out << "X-RateLimit-Remaining: "
        << rateRemaining("general-ip:" + req.ip, 900, 60) << "\r\n";
  }
  if (res.status == 429) out << "Retry-After: 60\r\n";
  out << "\r\n";
  if (req.method != "HEAD") out << res.body;
  return sendAllFd(fd, out.str(), false);
}
static bool urlDecode(const std::string& in, std::string& out, bool plusAsSpace) {
  out.clear();
  for (size_t i = 0; i < in.size(); i++) {
    char c = in[i];
    if (c == '%') {
      if (i + 2 >= in.size()) return false;
      std::string hex = in.substr(i + 1, 2);
      std::string byte;
      if (!fromHex(hex, byte) || byte.size() != 1) return false;
      out += byte[0];
      i += 2;
    } else if (c == '+' && plusAsSpace) out += ' ';
    else out += c;
  }
  for (unsigned char c : out) if (c < 0x20 || c == 0x7f) return false;
  return validUtf8(out);
}
static std::map<std::string, std::string> parseQuery(const std::string& query) {
  std::map<std::string, std::string> out;
  size_t pos = 0;
  while (pos <= query.size()) {
    size_t amp = query.find('&', pos);
    std::string part = query.substr(pos, amp == std::string::npos ? std::string::npos : amp - pos);
    if (!part.empty()) {
      size_t eq = part.find('=');
      std::string k, v;
      if (urlDecode(part.substr(0, eq), k, true) &&
          urlDecode(eq == std::string::npos ? "" : part.substr(eq + 1), v, true))
        out[k] = v;
    }
    if (amp == std::string::npos) break;
    pos = amp + 1;
  }
  return out;
}
static std::string cookieFlags(bool httpOnly, long long maxAge) {
  std::string s = "; Path=/; SameSite=Lax; Max-Age=" + std::to_string(maxAge);
  if (httpOnly) s += "; HttpOnly";
  if (g_cookieSecure || g_requestSecure) s += "; Secure";
  return s;
}
static bool isHexToken(const std::string& s) {
  if (s.size() != 64) return false;
  for (char c : s) {
    bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    if (!ok) return false;
  }
  return true;
}
// ---- Account memory, auth policy and trusted devices ----
// Internal extra kinds (trusted_device, magic_link, qr_login,
// passkey_credential, passkey_challenge, vapid_key, audit_event,
// password_state) are not in extraScope, so the generic extras API
// cannot read or write them. Extra data is encrypted at rest; secret
// values inside are encrypted again or stored only as hashes.
struct AuthPolicy {
  bool require2fa = false;
  long long sessionDays = 0;
  long long passwordExpiryDays = 0;
  std::vector<std::string> approvedDomains;
  std::vector<std::string> fileTypes;
};
// Caller holds g_dbMutex.
static std::vector<std::string> policyStringList(const Json& data,
                                                 const std::string& key) {
  std::vector<std::string> out;
  const Json* value = data.find(key);
  if (value && value->type == Json::Arr) {
    for (auto& item : value->arr)
      if (item.type == Json::Str && out.size() < 100)
        out.push_back(toLower(trim(item.str)));
  } else if (value && value->type == Json::Str) {
    std::string current;
    for (char c : value->str) {
      if (c == ',' || c == ' ' || c == ';') {
        if (!trim(current).empty()) out.push_back(toLower(trim(current)));
        current.clear();
      } else current += c;
    }
    if (!trim(current).empty()) out.push_back(toLower(trim(current)));
  }
  return out;
}
static AuthPolicy loadAuthPolicyLocked() {
  AuthPolicy policy;
  const Extra* latest = nullptr;
  for (auto& extra : g_db.extras) {
    if (extra.kind != "auth_policy") continue;
    if (!latest || extra.updated >= latest->updated) latest = &extra;
  }
  if (latest) {
    Json data;
    if (extraData(*latest, data)) {
      policy.require2fa = data.getBool("require2fa", data.getBool("requireTwoFactor"));
      policy.sessionDays = data.getInt("sessionDays");
      policy.passwordExpiryDays = data.getInt("passwordExpiryDays");
      policy.approvedDomains = policyStringList(data, "approvedDomains");
      policy.fileTypes = policyStringList(data, "fileTypes");
    }
  }
  for (auto& extra : g_db.extras) {
    if (extra.kind != "approved_domain") continue;
    Json data;
    if (!extraData(extra, data)) continue;
    std::string domain = toLower(trim(data.getStr("domain", data.getStr("name"))));
    if (!domain.empty() && !containsId(policy.approvedDomains, domain))
      policy.approvedDomains.push_back(domain);
  }
  for (auto& type : policy.fileTypes)
    if (!type.empty() && type[0] == '.') type = type.substr(1);
  return policy;
}
static Json authPolicyJson(const AuthPolicy& policy) {
  Json j = Json::object();
  j.set("require2fa", Json::boolean(policy.require2fa));
  j.set("sessionDays", Json::number(static_cast<double>(policy.sessionDays)));
  j.set("passwordExpiryDays",
        Json::number(static_cast<double>(policy.passwordExpiryDays)));
  j.set("approvedDomains", strListJson(policy.approvedDomains));
  j.set("fileTypes", strListJson(policy.fileTypes));
  return j;
}
static long long sessionSecondsLocked(bool remember) {
  long long seconds = remember ? 90LL * 24 * 3600 : SESSION_SECONDS;
  AuthPolicy policy = loadAuthPolicyLocked();
  if (policy.sessionDays > 0)
    seconds = std::min(seconds, policy.sessionDays * 24LL * 3600);
  return std::max(60LL, seconds);
}
static bool validDeviceId(const std::string& id) {
  if (id.empty() || id.size() > 128) return false;
  for (char c : id) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' ||
              c == ':';
    if (!ok) return false;
  }
  return true;
}
// Caller holds g_dbMutex. Does not save. Returns trusted flag, or
// false when the device id is invalid or the cap is reached.
static bool upsertTrustedDeviceLocked(const std::string& userId,
                                      const std::string& deviceId,
                                      const std::string& name,
                                      const std::string& kind,
                                      bool hasTrusted, bool trusted,
                                      Json* deviceOut) {
  if (!validDeviceId(deviceId)) return false;
  std::string cleanName = trim(name);
  if (cleanName.size() > 80) cleanName = cleanName.substr(0, 80);
  if (hasControl(cleanName, false) || !validUtf8(cleanName)) cleanName.clear();
  std::string cleanKind = trim(kind);
  if (cleanKind.size() > 40 || hasControl(cleanKind, false) ||
      !validUtf8(cleanKind))
    cleanKind.clear();
  Extra* existing = findExtraLocked("trusted_device", userId, deviceId);
  if (!existing) {
    long long count = 0;
    for (auto& extra : g_db.extras)
      if (extra.kind == "trusted_device" && extra.ownerId == userId) count++;
    if (count >= 20) return false;
    Json data = Json::object();
    data.set("deviceId", Json::string(deviceId));
    data.set("name", Json::string(cleanName.empty() ? "Device" : cleanName));
    data.set("kind", Json::string(cleanKind.empty() ? "web" : cleanKind));
    data.set("trusted", Json::boolean(hasTrusted && trusted));
    data.set("created", Json::number(static_cast<double>(nowMs())));
    data.set("lastSeen", Json::number(static_cast<double>(nowMs())));
    upsertExtraLocked("trusted_device", userId, "", deviceId, data);
    if (deviceOut) *deviceOut = data;
    return hasTrusted && trusted;
  }
  Json data;
  extraData(*existing, data);
  data.set("deviceId", Json::string(deviceId));
  if (!cleanName.empty()) data.set("name", Json::string(cleanName));
  if (data.getStr("name").empty()) data.set("name", Json::string("Device"));
  if (!cleanKind.empty()) data.set("kind", Json::string(cleanKind));
  if (data.getStr("kind").empty()) data.set("kind", Json::string("web"));
  if (hasTrusted) data.set("trusted", Json::boolean(trusted));
  if (!data.find("created"))
    data.set("created", Json::number(static_cast<double>(existing->created)));
  data.set("lastSeen", Json::number(static_cast<double>(nowMs())));
  existing->dataJson = jsonStringify(data);
  existing->updated = nowMs();
  if (deviceOut) *deviceOut = data;
  return data.getBool("trusted");
}
// Caller holds g_dbMutex. Does not save.
static void queueAuditEventLocked(const std::string& event,
                                  const std::string& actorId,
                                  const std::string& detail) {
  Json data = Json::object();
  data.set("event", Json::string(event));
  data.set("actorId", Json::string(actorId));
  data.set("detail", Json::string(detail.substr(0, 500)));
  data.set("ts", Json::number(static_cast<double>(nowMs())));
  Extra extra;
  extra.id = makeId("x");
  extra.kind = "audit_event";
  extra.ownerId = actorId;
  extra.targetId = event.substr(0, 80);
  extra.dataJson = jsonStringify(data);
  extra.created = extra.updated = nowMs();
  g_db.extras.push_back(extra);
  long long count = 0;
  for (auto& item : g_db.extras)
    if (item.kind == "audit_event") count++;
  while (count > 500) {
    auto it = std::find_if(g_db.extras.begin(), g_db.extras.end(),
        [](const Extra& item) { return item.kind == "audit_event"; });
    if (it == g_db.extras.end()) break;
    g_db.extras.erase(it);
    count--;
  }
}
// Caller holds g_dbMutex. Does not save.
static void notifyInboxLocked(const std::string& userId,
                              const std::string& type,
                              const std::string& text) {
  Json data = Json::object();
  data.set("type", Json::string(type));
  data.set("text", Json::string(text.substr(0, 500)));
  data.set("ts", Json::number(static_cast<double>(nowMs())));
  data.set("read", Json::boolean(false));
  Extra extra;
  extra.id = makeId("x");
  extra.kind = "notification_inbox";
  extra.ownerId = userId;
  extra.dataJson = jsonStringify(data);
  extra.created = extra.updated = nowMs();
  g_db.extras.push_back(extra);
  long long count = 0;
  for (auto& item : g_db.extras)
    if (item.kind == "notification_inbox" && item.ownerId == userId) count++;
  while (count > 100) {
    auto it = std::find_if(g_db.extras.begin(), g_db.extras.end(),
        [&](const Extra& item) {
          return item.kind == "notification_inbox" && item.ownerId == userId;
        });
    if (it == g_db.extras.end()) break;
    g_db.extras.erase(it);
    count--;
  }
}
// Caller holds g_dbMutex. Does not save.
static void notePasswordChangedLocked(const std::string& userId) {
  Json data = Json::object();
  data.set("changedAt", Json::number(static_cast<double>(nowMs())));
  upsertExtraLocked("password_state", userId, "", "", data);
}
static long long passwordChangedAtLocked(const User& user) {
  Extra* extra = findExtraLocked("password_state", user.id, "");
  if (extra) {
    Json data;
    if (extraData(*extra, data) && data.getInt("changedAt") > 0)
      return data.getInt("changedAt");
  }
  return user.created;
}
// Caller holds g_dbMutex. Verifies a TOTP code with per-account
// failure lockout (5 wrong codes locks TOTP for 5 minutes) and,
// when recordReplay is set, replay prevention: a code whose time
// step was already accepted for sign-in is refused again. State is
// a totp_state extra. Does not save; callers save.
static bool checkTotpLocked(const std::string& userId,
                            const std::string& totpSecretEnc,
                            const std::string& code, bool recordReplay) {
  std::string clean;
  for (char c : code) if (c >= '0' && c <= '9') clean += c;
  if (clean.size() != 6) return false;
  Json state = Json::object();
  Extra* existing = findExtraLocked("totp_state", userId, "");
  if (existing) extraData(*existing, state);
  long long now = nowSec();
  if (state.getInt("lockedUntil") > now) return false;
  std::string secret;
  long long counter = -1;
  if (decryptField(totpSecretEnc, secret))
    counter = totpVerifyCounter(secret, clean, now);
  bool replay = recordReplay && counter >= 0 &&
                counter <= state.getInt("lastCounter", -1);
  if (counter < 0 || replay) {
    long long failures = state.getInt("failures") + 1;
    state.set("failures", Json::number(static_cast<double>(failures)));
    if (failures >= 5) {
      state.set("lockedUntil",
                Json::number(static_cast<double>(now + 300)));
      state.set("failures", Json::number(0));
    }
    upsertExtraLocked("totp_state", userId, "", "", state);
    return false;
  }
  state.set("failures", Json::number(0));
  state.set("lockedUntil", Json::number(0));
  if (recordReplay)
    state.set("lastCounter", Json::number(static_cast<double>(counter)));
  upsertExtraLocked("totp_state", userId, "", "", state);
  return true;
}
static void resetTotpStateLocked(const std::string& userId) {
  g_db.extras.erase(
      std::remove_if(g_db.extras.begin(), g_db.extras.end(),
          [&](const Extra& e) {
            return e.kind == "totp_state" && e.ownerId == userId;
          }),
      g_db.extras.end());
}
static std::vector<std::pair<std::string, std::string>> clearAccountCookies(
    const std::string& userId) {
  return {{"Set-Cookie", "hacko_acct_" + userId + "=" + cookieFlags(true, 0)},
          {"Set-Cookie", "hacko_csrf_" + userId + "=" + cookieFlags(false, 0)}};
}
// Creates a session, returns Set-Cookie headers. Caller holds g_dbMutex.
// Remembered sessions last 90 days, others 7 days, capped by any auth
// policy sessionDays. Per-account cookies mirror the active ones so
// several remembered accounts can coexist in one browser.
static std::vector<std::pair<std::string, std::string>> startSessionLocked(
    const User& user, bool remember = false, long long* expiresOut = nullptr) {
  long long seconds = sessionSecondsLocked(remember);
  std::string token = randomHex(32);
  std::string csrf = randomHex(32);
  Session s;
  s.userId = user.id;
  s.csrfHash = toHex(sha256(csrf));
  s.expires = nowSec() + seconds;
  g_db.sessions[toHex(sha256(token))] = s;
  saveDbLocked();
  if (expiresOut) *expiresOut = s.expires;
  return {{"Set-Cookie", "hacko_session=" + token + cookieFlags(true, seconds)},
          {"Set-Cookie", "hacko_csrf=" + csrf + cookieFlags(false, seconds)},
          {"Set-Cookie", "hacko_acct_" + user.id + "=" + token +
                             cookieFlags(true, seconds)},
          {"Set-Cookie", "hacko_csrf_" + user.id + "=" + csrf +
                             cookieFlags(false, seconds)}};
}
struct AuthContext {
  User user;
  std::string sessionHash;
  Session session;
  bool ok = false;
};
static AuthContext authenticate(const Request& req) {
  AuthContext ctx;
  std::string token = req.cookie("hacko_session");
  if (!isHexToken(token)) return ctx;
  std::string hash = toHex(sha256(token));
  std::lock_guard<std::mutex> lock(g_dbMutex);
  auto it = g_db.sessions.find(hash);
  if (it == g_db.sessions.end()) return ctx;
  if (it->second.expires <= nowSec()) {
    g_db.sessions.erase(it);
    saveDbLocked();
    return ctx;
  }
  const User* user = findUserLocked(it->second.userId);
  if (!user || user->bot) return ctx;
  if (user->banned) {
    // A ban kills the session itself, not just posting.
    std::string bannedId = user->id;
    revokeUserAccessLocked(bannedId);
    saveDbLocked();
    return ctx;
  }
  ctx.user = *user;
  ctx.sessionHash = hash;
  ctx.session = it->second;
  ctx.ok = true;
  return ctx;
}
static bool checkCsrf(const Request& req, const AuthContext* auth) {
  std::string cookie = req.cookie("hacko_csrf");
  std::string header = req.header("x-csrf-token");
  if (!isHexToken(cookie) || !isHexToken(header)) return false;
  if (!constantTimeEqual(cookie, header)) return false;
  if (auth) {
    std::string hash = toHex(sha256(header));
    if (!constantTimeEqual(hash, auth->session.csrfHash)) return false;
  }
  return true;
}
static bool checkOrigin(const Request& req) {
  std::string origin = req.header("origin");
  if (origin.empty()) return true;
  std::string host = req.header("host");
  return origin == requestOrigin(req) || origin == publicOrigin() ||
         origin == "http://" + host || origin == "https://" + host;
}
static bool parseJsonBody(const Request& req, Json& out) {
  if (req.body.empty()) { out = Json::object(); return true; }
  std::string type = toLower(req.header("content-type"));
  if (type.rfind("application/json", 0) != 0) return false;
  JsonParser parser(req.body);
  return parser.parse(out) && out.type == Json::Obj;
}

// Call media relay through Hacko itself, same as Node. Direct
// WebRTC and TURN first; when ICE cannot connect across networks
// (Actions plus quick tunnel: no inbound UDP, TURN local to the
// runner) the page falls back to this WebSocket on the same HTTPS
// origin. Authenticated, room checked, shield blocked refused,
// guests denied, caps and byte rate cap. No open relay.
struct RelayClient {
  int fd = -1;
  std::string userId, room, callId, ip;
  std::mutex writeMutex;
  std::atomic<bool> dead{false};
  double tokens = 1600000;
  long long tokenAt = 0;
  int strikes = 0;
  long long frames = 0;
  long long dropped = 0;
  bool loadtest = false;
};
static std::mutex g_relayMutex;
static std::vector<std::shared_ptr<RelayClient>> g_relayClients;
static std::string relayFrame(int opcode, const std::string& payload) {
  std::string out;
  out.push_back(static_cast<char>(0x80 | opcode));
  size_t len = payload.size();
  if (len < 126) {
    out.push_back(static_cast<char>(len));
  } else if (len < 65536) {
    out.push_back(static_cast<char>(126));
    out.push_back(static_cast<char>((len >> 8) & 255));
    out.push_back(static_cast<char>(len & 255));
  } else {
    out.push_back(static_cast<char>(127));
    for (int i = 7; i >= 0; i--)
      out.push_back(static_cast<char>((len >> (i * 8)) & 255));
  }
  out += payload;
  return out;
}
static bool relaySend(const std::shared_ptr<RelayClient>& client,
                      int opcode, const std::string& payload) {
  if (client->dead) return false;
  std::string frame = relayFrame(opcode, payload);
  std::lock_guard<std::mutex> lock(client->writeMutex);
  size_t off = 0;
  // A slow receiver must never stall the sender thread: that stall
  // held up every later audio chunk from the same person. Media
  // that cannot go now is dropped whole. Only a frame already
  // partly written is finished, briefly, so the stream stays valid.
  long long deadline = nowMs() + 250;
  while (off < frame.size()) {
    ssize_t n = send(client->fd, frame.data() + off,
        frame.size() - off, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (n > 0) { off += static_cast<size_t>(n); continue; }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
        off == 0 && opcode == 2) {
      client->dropped++;
      return true;  // slow receiver: drop this media frame
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
        nowMs() < deadline) {
      pollfd pfd{}; pfd.fd = client->fd; pfd.events = POLLOUT;
      poll(&pfd, 1, 10);
      continue;
    }
    client->dead = true;
    return false;
  }
  return true;
}
static void relayText(const std::shared_ptr<RelayClient>& client,
                      const Json& obj) {
  relaySend(client, 1, jsonStringify(obj));
}
static std::vector<std::shared_ptr<RelayClient>> relayPeers(
    const std::shared_ptr<RelayClient>& client) {
  std::lock_guard<std::mutex> lock(g_relayMutex);
  std::vector<std::shared_ptr<RelayClient>> out;
  for (auto& c : g_relayClients)
    if (!c->dead && c != client && c->room == client->room &&
        c->callId == client->callId) out.push_back(c);
  return out;
}
static void relayRemove(const std::shared_ptr<RelayClient>& client) {
  {
    std::lock_guard<std::mutex> lock(g_relayMutex);
    g_relayClients.erase(std::remove(g_relayClients.begin(),
        g_relayClients.end(), client), g_relayClients.end());
  }
  Json leave = Json::object();
  leave.set("type", Json::string("peer-leave"));
  leave.set("userId", Json::string(client->userId));
  for (auto& peer : relayPeers(client)) relayText(peer, leave);
}
static void serveCallRelay(int fd, const Request& req,
                           const Response& res) {
  std::string key = req.header("sec-websocket-key");
  std::string magic = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int digestLen = 0;
  EVP_Digest(magic.data(), magic.size(), digest, &digestLen,
             EVP_sha1(), nullptr);
  std::string accept = b64Encode(
      std::string(reinterpret_cast<char*>(digest), digestLen));
  std::string head = "HTTP/1.1 101 Switching Protocols\r\n"
      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
      "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
  int one = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  timeval tv{10, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (!sendAllFd(fd, head, false)) return;
  auto client = std::make_shared<RelayClient>();
  client->fd = fd;
  client->userId = res.wsUserId;
  client->room = res.wsRoom;
  client->callId = res.wsCallId;
  client->ip = clientIp(req);
  client->loadtest = loadtestOk(req.ip, req.header("x-hacko-loadtest"));
  client->tokenAt = nowMs();
  {
    std::lock_guard<std::mutex> lock(g_relayMutex);
    g_relayClients.push_back(client);
  }
  Json hello = Json::object();
  hello.set("type", Json::string("hello"));
  Json peers = Json::array();
  for (auto& peer : relayPeers(client))
    peers.arr.push_back(Json::string(peer->userId));
  hello.set("peers", peers);
  relayText(client, hello);
  Json join = Json::object();
  join.set("type", Json::string("peer-join"));
  join.set("userId", Json::string(client->userId));
  for (auto& peer : relayPeers(client)) relayText(peer, join);
  std::string buf;
  int fragOp = 0;
  std::string frag;
  while (!client->dead) {
    // Parse every complete frame already buffered.
    bool needMore = false;
    while (!needMore && !client->dead) {
      if (buf.size() < 2) { needMore = true; break; }
      unsigned char b0 = static_cast<unsigned char>(buf[0]);
      unsigned char b1 = static_cast<unsigned char>(buf[1]);
      bool fin = (b0 & 0x80) != 0;
      int opcode = b0 & 0x0f;
      bool masked = (b1 & 0x80) != 0;
      unsigned long long len = b1 & 0x7f;
      size_t off = 2;
      if (len == 126) {
        if (buf.size() < off + 2) { needMore = true; break; }
        len = (static_cast<unsigned char>(buf[off]) << 8) |
              static_cast<unsigned char>(buf[off + 1]);
        off += 2;
      } else if (len == 127) {
        if (buf.size() < off + 8) { needMore = true; break; }
        len = 0;
        for (int i = 0; i < 8; i++)
          len = (len << 8) | static_cast<unsigned char>(buf[off + i]);
        off += 8;
      }
      if (len > 2097152 || !masked) { client->dead = true; break; }
      if (buf.size() < off + 4 + len) { needMore = true; break; }
      std::string mask = buf.substr(off, 4); off += 4;
      std::string payload = buf.substr(off, static_cast<size_t>(len));
      buf.erase(0, off + static_cast<size_t>(len));
      for (size_t i = 0; i < payload.size(); i++)
        payload[i] = static_cast<char>(payload[i] ^ mask[i & 3]);
      if (opcode == 8) { client->dead = true; break; }
      if (opcode == 9) { relaySend(client, 10, payload); continue; }
      if (opcode == 10) continue;
      if (opcode != 0 && opcode != 1 && opcode != 2) {
        client->dead = true; break;
      }
      if (opcode != 0) { fragOp = opcode; frag.clear(); }
      frag += payload;
      if (frag.size() > 2097152) { client->dead = true; break; }
      if (!fin) continue;
      std::string full = frag;
      int op = fragOp;
      frag.clear();
      if (op == 1) {
        if (full.find("\"ping\"") != std::string::npos) {
          Json pong = Json::object();
          pong.set("type", Json::string("pong"));
          relayText(client, pong);
        }
        continue;
      }
      if (full.empty()) continue;
      // 0 presence, 1 audio, 2 video, 3 screen, 4 control
      unsigned char kind = static_cast<unsigned char>(full[0]);
      if (kind > 4) continue;
      if (kind == 4 && full.size() > 16) continue;
      // One oversize frame drops that frame only. Closing here
      // killed screen share outright and took audio with it.
      if (full.size() > 262144) { client->dropped++; continue; }
      long long now = nowMs();
      client->tokens = std::min(1600000.0,
          client->tokens + (now - client->tokenAt) * 1200.0);
      client->tokenAt = now;
      // Every kind charged, audio is far under refill.
      if (static_cast<double>(full.size()) > client->tokens) {
        client->dropped++;
        continue;
      }
      client->tokens -= static_cast<double>(full.size());
      client->frames++;
      if (shieldBlockedIp(client->ip) && !client->loadtest) { client->dead = true; break; }
      std::string out;
      out.push_back(full[0]);
      out.push_back(static_cast<char>(client->userId.size()));
      out += client->userId;
      out += full.substr(1);
      for (auto& peer : relayPeers(client)) {
        bool blocked = false;
        {
          std::lock_guard<std::mutex> lock(g_dbMutex);
          blocked = eitherBlockedLocked(client->userId, peer->userId);
        }
        if (!blocked) relaySend(peer, 2, out);
      }
    }
    if (client->dead) break;
    pollfd pfd{}; pfd.fd = fd; pfd.events = POLLIN;
    int ready = poll(&pfd, 1, 1000);
    if (ready > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
      char tmp[65536];
      ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
      if (n > 0) buf.append(tmp, static_cast<size_t>(n));
      else if (n == 0) break;
      else if (errno != EINTR && errno != EAGAIN &&
               errno != EWOULDBLOCK) break;
    }
  }
  client->dead = true;
  std::cout << "Call relay closed: " << client->frames
            << " frames, " << client->dropped << " dropped.\n"
            << std::flush;
  relayRemove(client);
}

static void broadcastToRoom(const std::string& event, const Json& data,
                            const std::string& room) {
  if (room.rfind("dm.", 0) == 0) {
    auto audience = dmAudience(room);
    broadcast(event, data, &audience);
    return;
  }
  std::vector<std::string> members;
  bool restricted = false;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    const Channel* c = findChannelLocked(room);
    if (c && (c->isPrivate ||
              channelOrgIdLocked(c->id) != kDefaultOrgId)) {
      // Private and org channels only broadcast to people who can
      // see the channel.
      restricted = true;
      for (auto& u : g_db.users)
        if (!u.bot && canSeeChannelLocked(u, *c)) members.push_back(u.id);
    } else if (c) {
      // Public rooms go to everyone except guests who are not members.
      std::vector<std::string> effective = effectiveMembersLocked(*c);
      bool anyGuestOutsider = false;
      for (auto& u : g_db.users)
        if (u.role == "guest" && !containsId(effective, u.id))
          anyGuestOutsider = true;
      if (anyGuestOutsider) {
        restricted = true;
        for (auto& u : g_db.users)
          if (!u.bot &&
              (u.role != "guest" || containsId(effective, u.id)))
            members.push_back(u.id);
      }
    }
  }
  if (restricted) broadcast(event, data, &members);
  else broadcast(event, data, nullptr);
}
static void broadcastChannel(const std::string& event, const Channel& channel,
                             const User& viewer) {
  Json data = Json::object();
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    const Channel* fresh = findChannelLocked(channel.id);
    if (!fresh) return;
    data.set("channel", channelJsonLocked(*fresh, viewer));
  }
  broadcastToRoom(event, data, channel.id);
}
// Live extra events, same names, payload and audience as the Node
// server: {item} to the owner for private kinds, admins for admin
// and workspace-secret kinds, approvers for join requests and
// message reports, the room for channel kinds, everyone else.
// Caller does not hold g_dbMutex; extra is a copy.
static void broadcastExtra(const std::string& event, const Extra& extra) {
  Json data = Json::object();
  data.set("item", extraJson(extra));
  int scope = extraScope(extra.kind);
  if (scope == 1) {
    std::vector<std::string> only = {extra.ownerId};
    broadcast(event, data, &only);
    return;
  }
  if (scope == 4 || extraWorkspaceAdminReadKind(extra.kind)) {
    std::vector<std::string> only;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      for (auto& u : g_db.users)
        if (!u.bot && isAdminOrAbove(u)) only.push_back(u.id);
    }
    if (!containsId(only, extra.ownerId)) only.push_back(extra.ownerId);
    broadcast(event, data, &only);
    return;
  }
  if (extra.kind == "join_request" || extra.kind == "message_report") {
    std::vector<std::string> only;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      for (auto& u : g_db.users) {
        if (u.bot || !isModOrAbove(u)) continue;
        if (extra.kind == "join_request" &&
            !joinApproverLocked(u, extra.room))
          continue;
        only.push_back(u.id);
      }
      const Channel* channel = findChannelLocked(extra.room);
      if (channel && !containsId(only, channel->createdBy))
        only.push_back(channel->createdBy);
    }
    if (!containsId(only, extra.ownerId)) only.push_back(extra.ownerId);
    broadcast(event, data, &only);
    return;
  }
  if (scope == 2) {
    broadcastToRoom(event, data, extra.room);
    return;
  }
  broadcast(event, data, nullptr);
}

// Caller holds g_dbMutex.
static void recordLoginLocked(const std::string& userId,
                              const std::string& username,
                              const std::string& ip, bool ok) {
  LoginHistory h;
  h.id = makeId("lh"); h.userId = userId;
  h.usernameIdx = usernameIndex(username);
  h.ip = ip; h.ts = nowMs(); h.ok = ok;
  g_db.loginHistory.push_back(h);
  while (g_db.loginHistory.size() > 1000)
    g_db.loginHistory.erase(g_db.loginHistory.begin());
}
// Caller holds g_dbMutex. Posts a bot message, returns decorated JSON.
static Json botMessageLocked(const std::string& room, const std::string& text) {
  Message msg;
  msg.id = makeId("m"); msg.room = room; msg.authorId = "u_hacko";
  msg.text = text; msg.ts = nowMs();
  g_db.messages.push_back(msg);
  return decorateMessageLocked(g_db.messages.back());
}
// ---- Public auth routes: remembered accounts, magic links, QR login,
// passkey login and the push VAPID key. Authenticated counterparts
// (devices, passkey register, QR approve) live with the parity routes.
static std::string rpIdFromRequest(const Request& req) {
  std::string host = trim(req.header("host"));
  if (!host.empty() && host[0] == '[') {
    size_t close = host.find(']');
    if (close != std::string::npos) return host.substr(1, close - 1);
    return host;
  }
  size_t colon = host.rfind(':');
  if (colon != std::string::npos) host = host.substr(0, colon);
  return toLower(host);
}
static std::string originFromRequest(const Request& req) {
  std::string origin = trim(req.header("origin"));
  if (!origin.empty()) return origin;
  return std::string(g_cookieSecure ? "https://" : "http://") +
         trim(req.header("host"));
}
// Caller holds g_dbMutex. Builds state plus session fields and the
// session cookies for a fresh sign in.
static Response sessionStateResponseLocked(const User& user, const Json& body,
                                           int status) {
  bool remember = body.getBool("remember");
  std::string deviceId = trim(body.getStr("deviceId"));
  std::string deviceName = trim(body.getStr("deviceName", body.getStr("name")));
  bool hasDevice = validDeviceId(deviceId);
  bool trusted = false;
  if (hasDevice)
    trusted = upsertTrustedDeviceLocked(user.id, deviceId, deviceName,
                                        body.getStr("deviceKind", "web"),
                                        false, false, nullptr);
  Json root = stateForLocked(user);
  long long expires = 0;
  Response res = jsonResponse(status, root);
  res.headers = startSessionLocked(user, remember, &expires);
  // Rebuild the body now that the expiry is known.
  root.set("sessionExpires", Json::number(static_cast<double>(expires)));
  root.set("remember", Json::boolean(remember));
  if (hasDevice) {
    Json device = Json::object();
    device.set("deviceId", Json::string(deviceId));
    device.set("trusted", Json::boolean(trusted));
    root.set("trustedDevice", device);
  }
  res.body = jsonStringify(root);
  return res;
}
// Caller holds g_dbMutex. Drops expired magic, QR and challenge rows.
static void pruneAuthExtrasLocked() {
  long long now = nowSec();
  g_db.extras.erase(
      std::remove_if(g_db.extras.begin(), g_db.extras.end(),
          [&](const Extra& extra) {
            if (extra.kind != "magic_link" && extra.kind != "qr_login" &&
                extra.kind != "passkey_challenge")
              return false;
            Json data;
            if (!extraData(extra, data)) return true;
            long long expires = data.getInt("expires");
            return expires > 0 && expires <= now;
          }),
      g_db.extras.end());
}

// Admin password reset for support. The code is shown to the admin
// once, to pass to the person. Only its SHA-256 hash is stored, in
// an encrypted extras row in SQL, so curl or the SQL viewer cannot
// read a usable code, the old password, or its hash. Codes last
// one hour, work once, and a new code kills the old ones. The row
// format matches the Node server so either backend can consume a
// code the other created on the same database.
static std::string normalizeResetCode(const std::string& raw) {
  std::string out;
  for (char c : raw) {
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) out += c;
  }
  return out;
}
// Caller holds g_dbMutex. Does not save.
static void prunePasswordResetsLocked() {
  long long now = nowMs();
  long long cutoff = now - 7LL * 86400000;
  g_db.extras.erase(
      std::remove_if(g_db.extras.begin(), g_db.extras.end(),
          [&](const Extra& extra) {
            if (extra.kind != "password_reset") return false;
            Json data;
            if (!extraData(extra, data)) return true;
            long long expires = data.getInt("expiresAt");
            long long used = data.getInt("usedAt");
            return !((expires > cutoff && used > cutoff) ||
                     expires > now);
          }),
      g_db.extras.end());
}
// Caller holds g_dbMutex. Does not save. Returns the plain code
// once; only its hash is kept.
static std::string createPasswordResetLocked(const User& admin,
                                             const User& target,
                                             long long& expiresAt) {
  prunePasswordResetsLocked();
  g_db.extras.erase(
      std::remove_if(g_db.extras.begin(), g_db.extras.end(),
          [&](const Extra& extra) {
            if (extra.kind != "password_reset" ||
                extra.ownerId != target.id)
              return false;
            Json data;
            return !extraData(extra, data) || data.getInt("usedAt") == 0;
          }),
      g_db.extras.end());
  static const char* alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  std::string raw;
  std::string bytes = randomBytes(16);
  for (int i = 0; i < 16; i++)
    raw += alphabet[static_cast<unsigned char>(bytes[i]) % 31];
  long long now = nowMs();
  expiresAt = now + 60LL * 60 * 1000;
  Json data = Json::object();
  data.set("codeHash", Json::string(toHex(sha256(raw))));
  data.set("userId", Json::string(target.id));
  data.set("createdBy", Json::string(admin.id));
  data.set("createdAt", Json::number(static_cast<double>(now)));
  data.set("expiresAt", Json::number(static_cast<double>(expiresAt)));
  data.set("usedAt", Json::number(0));
  Extra extra;
  extra.id = makeId("x");
  extra.kind = "password_reset";
  extra.ownerId = target.id;
  extra.dataJson = jsonStringify(data);
  extra.created = extra.updated = now;
  g_db.extras.push_back(extra);
  queueAuditEventLocked("password_reset_created", admin.id,
                        "admin=" + admin.username +
                            " user=" + target.username);
  return raw.substr(0, 4) + "-" + raw.substr(4, 4) + "-" +
         raw.substr(8, 4) + "-" + raw.substr(12, 4);
}

// ---- EC P-256 helpers for passkeys and Web Push ----
static EVP_PKEY* ecPublicKeyFromXY(const std::string& x, const std::string& y) {
  if (x.size() != 32 || y.size() != 32) return nullptr;
  std::string point;
  point += static_cast<char>(0x04);
  point += x;
  point += y;
  OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
  if (!bld) return nullptr;
  OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                                  "prime256v1", 0);
  OSSL_PARAM_BLD_push_octet_string(
      bld, OSSL_PKEY_PARAM_PUB_KEY,
      const_cast<char*>(point.data()), point.size());
  OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
  EVP_PKEY_CTX* ctx =
      EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  EVP_PKEY* pkey = nullptr;
  if (ctx && params && EVP_PKEY_fromdata_init(ctx) == 1)
    EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
  if (ctx) EVP_PKEY_CTX_free(ctx);
  if (params) OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  return pkey;
}
static bool ecKeyParts(EVP_PKEY* pkey, std::string& x, std::string& y) {
  BIGNUM* bx = nullptr;
  BIGNUM* by = nullptr;
  bool ok = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &bx) == 1 &&
            EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &by) == 1;
  if (ok) {
    x.assign(32, '\0');
    y.assign(32, '\0');
    ok = BN_bn2binpad(bx, reinterpret_cast<unsigned char*>(&x[0]), 32) == 32 &&
         BN_bn2binpad(by, reinterpret_cast<unsigned char*>(&y[0]), 32) == 32;
  }
  if (bx) BN_free(bx);
  if (by) BN_free(by);
  return ok;
}
static bool generateEcKeyPair(std::string& publicPoint, std::string& privatePem) {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  EVP_PKEY* pkey = nullptr;
  bool ok = ctx && EVP_PKEY_keygen_init(ctx) == 1 &&
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) > 0 &&
            EVP_PKEY_keygen(ctx, &pkey) == 1 && pkey;
  if (ctx) EVP_PKEY_CTX_free(ctx);
  if (!ok) {
    if (pkey) EVP_PKEY_free(pkey);
    return false;
  }
  std::string x, y;
  ok = ecKeyParts(pkey, x, y);
  BIO* bio = BIO_new(BIO_s_mem());
  ok = ok && bio && PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0,
                                             nullptr, nullptr) == 1;
  if (ok) {
    char* data = nullptr;
    long size = BIO_get_mem_data(bio, &data);
    if (size > 0 && data) privatePem.assign(data, static_cast<size_t>(size));
    else ok = false;
  }
  if (bio) BIO_free(bio);
  EVP_PKEY_free(pkey);
  if (!ok) return false;
  publicPoint = std::string(1, static_cast<char>(0x04)) + x + y;
  return true;
}
static EVP_PKEY* ecPrivateKeyFromPem(const std::string& pem) {
  BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
  if (!bio) return nullptr;
  EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  return pkey;
}
// ES256 signature as raw r||s, for JWTs.
static bool signEs256Raw(const std::string& privatePem,
                         const std::string& message, std::string& rawSig) {
  EVP_PKEY* pkey = ecPrivateKeyFromPem(privatePem);
  if (!pkey) return false;
  EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();
  size_t sigSize = 0;
  bool ok = mdCtx &&
      EVP_DigestSignInit(mdCtx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
      EVP_DigestSignUpdate(mdCtx, message.data(), message.size()) == 1 &&
      EVP_DigestSignFinal(mdCtx, nullptr, &sigSize) == 1 && sigSize > 0;
  std::string der;
  if (ok) {
    der.assign(sigSize, '\0');
    ok = EVP_DigestSignFinal(
             mdCtx, reinterpret_cast<unsigned char*>(&der[0]), &sigSize) == 1;
    der.resize(sigSize);
  }
  if (mdCtx) EVP_MD_CTX_free(mdCtx);
  EVP_PKEY_free(pkey);
  if (!ok) return false;
  const unsigned char* ptr =
      reinterpret_cast<const unsigned char*>(der.data());
  ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &ptr,
                                 static_cast<long>(der.size()));
  if (!sig) return false;
  const BIGNUM* r = nullptr;
  const BIGNUM* s = nullptr;
  ECDSA_SIG_get0(sig, &r, &s);
  rawSig.assign(64, '\0');
  ok = r && s &&
       BN_bn2binpad(r, reinterpret_cast<unsigned char*>(&rawSig[0]), 32) == 32 &&
       BN_bn2binpad(s, reinterpret_cast<unsigned char*>(&rawSig[32]), 32) == 32;
  ECDSA_SIG_free(sig);
  return ok;
}
static bool verifyEs256(const std::string& x, const std::string& y,
                        const std::string& message,
                        const std::string& derSig) {
  EVP_PKEY* pkey = ecPublicKeyFromXY(x, y);
  if (!pkey) return false;
  EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();
  bool ok = mdCtx &&
      EVP_DigestVerifyInit(mdCtx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
      EVP_DigestVerifyUpdate(mdCtx, message.data(), message.size()) == 1 &&
      EVP_DigestVerifyFinal(
          mdCtx, reinterpret_cast<const unsigned char*>(derSig.data()),
          derSig.size()) == 1;
  if (mdCtx) EVP_MD_CTX_free(mdCtx);
  EVP_PKEY_free(pkey);
  return ok;
}
static std::string hkdfSha256(const std::string& salt, const std::string& ikm,
                              const std::string& info, size_t length) {
  std::string prk = hmacSha256(salt.empty() ? std::string(32, '\0') : salt, ikm);
  std::string out, block;
  unsigned char counter = 1;
  while (out.size() < length) {
    block = hmacSha256(prk, block + info + std::string(1, static_cast<char>(counter++)));
    out += block;
  }
  out.resize(length);
  return out;
}
// Caller holds g_dbMutex. Creates the VAPID keypair on first use.
static bool ensureVapidLocked(std::string& publicKeyB64,
                              std::string& privatePem, bool& created) {
  created = false;
  for (auto& extra : g_db.extras) {
    if (extra.kind != "vapid_key") continue;
    Json data;
    if (!extraData(extra, data)) continue;
    publicKeyB64 = data.getStr("publicKey");
    std::string enc = data.getStr("privateKeyEnc");
    if (!publicKeyB64.empty() && !enc.empty() &&
        decryptField(enc, privatePem) && !privatePem.empty())
      return true;
  }
  std::string publicPoint;
  if (!generateEcKeyPair(publicPoint, privatePem)) return false;
  publicKeyB64 = b64UrlEncode(publicPoint);
  Json data = Json::object();
  data.set("publicKey", Json::string(publicKeyB64));
  data.set("privateKeyEnc", Json::string(encryptField(privatePem)));
  upsertExtraLocked("vapid_key", "", "", "default", data);
  created = true;
  return true;
}
// Sends one Web Push message (RFC 8291 aes128gcm, VAPID ES256).
// Returns the push service status, or 0 with a plain error.
static int sendWebPush(const std::string& endpoint,
                       const std::string& uaPublic, const std::string& authSecret,
                       const std::string& payload,
                       const std::string& vapidPublicB64,
                       const std::string& vapidPrivatePem,
                       const std::string& subject, std::string& error) {
  error = "Push could not be sent.";
  hc::Url url;
  if (!hc::parseUrl(endpoint, url) || url.scheme != "https") {
    error = "Push endpoint is not valid.";
    return 0;
  }
  if (uaPublic.size() != 65 || uaPublic[0] != 0x04 || authSecret.size() < 16) {
    error = "Push subscription keys are not valid.";
    return 0;
  }
  std::string asPublic, asPrivatePem;
  if (!generateEcKeyPair(asPublic, asPrivatePem)) return 0;
  EVP_PKEY* uaKey = ecPublicKeyFromXY(uaPublic.substr(1, 32),
                                      uaPublic.substr(33, 32));
  EVP_PKEY* asKey = ecPrivateKeyFromPem(asPrivatePem);
  std::string shared;
  bool ok = uaKey && asKey;
  if (ok) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(asKey, nullptr);
    size_t sharedLen = 0;
    ok = ctx && EVP_PKEY_derive_init(ctx) == 1 &&
         EVP_PKEY_derive_set_peer(ctx, uaKey) == 1 &&
         EVP_PKEY_derive(ctx, nullptr, &sharedLen) == 1 && sharedLen == 32;
    if (ok) {
      shared.assign(sharedLen, '\0');
      ok = EVP_PKEY_derive(
               ctx, reinterpret_cast<unsigned char*>(&shared[0]),
               &sharedLen) == 1;
      shared.resize(sharedLen);
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
  }
  if (uaKey) EVP_PKEY_free(uaKey);
  if (asKey) EVP_PKEY_free(asKey);
  if (!ok) return 0;
  std::string salt = randomBytes(16);
  std::string info = "WebPush: info";
  info += '\0';
  info += uaPublic;
  info += asPublic;
  std::string ikm = hkdfSha256(authSecret, shared, info, 32);
  std::string cek = hkdfSha256(
      salt, ikm, std::string("Content-Encoding: aes128gcm") + '\0', 16);
  std::string nonce = hkdfSha256(
      salt, ikm, std::string("Content-Encoding: nonce") + '\0', 12);
  std::string plain = payload;
  plain += static_cast<char>(0x02);  // final record padding delimiter
  std::string cipher(plain.size(), '\0');
  unsigned char tag[16];
  EVP_CIPHER_CTX* cipherCtx = EVP_CIPHER_CTX_new();
  int len = 0;
  ok = cipherCtx &&
      EVP_EncryptInit_ex(cipherCtx, EVP_aes_128_gcm(), nullptr, nullptr,
                         nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(cipherCtx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
      EVP_EncryptInit_ex(
          cipherCtx, nullptr, nullptr,
          reinterpret_cast<const unsigned char*>(cek.data()),
          reinterpret_cast<const unsigned char*>(nonce.data())) == 1 &&
      EVP_EncryptUpdate(
          cipherCtx, reinterpret_cast<unsigned char*>(&cipher[0]), &len,
          reinterpret_cast<const unsigned char*>(plain.data()),
          static_cast<int>(plain.size())) == 1 &&
      EVP_EncryptFinal_ex(
          cipherCtx,
          reinterpret_cast<unsigned char*>(&cipher[0]) + plain.size(),
          &len) == 1 &&
      EVP_CIPHER_CTX_ctrl(cipherCtx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
  if (cipherCtx) EVP_CIPHER_CTX_free(cipherCtx);
  if (!ok) return 0;
  std::string body = salt;
  body += std::string("\x00\x00\x10\x00", 4);  // record size 4096
  body += static_cast<char>(asPublic.size());
  body += asPublic;
  body += cipher;
  body += std::string(reinterpret_cast<char*>(tag), 16);
  Json header = Json::object();
  header.set("typ", Json::string("JWT"));
  header.set("alg", Json::string("ES256"));
  Json claims = Json::object();
  claims.set("aud", Json::string("https://" + url.authority()));
  claims.set("exp", Json::number(static_cast<double>(nowSec() + 12 * 3600)));
  claims.set("sub", Json::string(subject));
  std::string signingInput = b64UrlEncode(jsonStringify(header)) + "." +
                             b64UrlEncode(jsonStringify(claims));
  std::string rawSig;
  if (!signEs256Raw(vapidPrivatePem, signingInput, rawSig)) return 0;
  std::string jwt = signingInput + "." + b64UrlEncode(rawSig);
  hc::Options opts;
  opts.allowPrivate = false;
  opts.httpsPortOnly = true;
  opts.verifyTls = true;
  opts.maxBodyBytes = 64 * 1024;
  opts.timeoutSec = 5;
  opts.maxRedirects = 0;
  hc::Result res = hc::request(
      "POST", endpoint,
      {{"Authorization", "vapid t=" + jwt + ", k=" + vapidPublicB64},
       {"TTL", "60"},
       {"Urgency", "normal"},
       {"Content-Encoding", "aes128gcm"},
       {"Content-Type", "application/octet-stream"}},
      body, opts);
  if (!res.error.empty()) {
    error = res.error;
    return 0;
  }
  if (res.status < 200 || res.status >= 300)
    error = "Push service returned " + std::to_string(res.status) + ".";
  else
    error.clear();
  return res.status;
}

// ---- Minimal CBOR reader for attestation objects and COSE keys ----
struct Cbor {
  enum Type { Int, Bytes, Text, Array, Map, Other } type = Other;
  long long i = 0;
  std::string s;
  std::vector<Cbor> arr;
  std::vector<std::pair<Cbor, Cbor>> map;
  const Cbor* findInt(long long key) const {
    if (type != Map) return nullptr;
    for (auto& kv : map)
      if (kv.first.type == Int && kv.first.i == key) return &kv.second;
    return nullptr;
  }
  const Cbor* findText(const std::string& key) const {
    if (type != Map) return nullptr;
    for (auto& kv : map)
      if (kv.first.type == Text && kv.first.s == key) return &kv.second;
    return nullptr;
  }
};
static bool parseCbor(const std::string& data, size_t& pos, Cbor& out,
                      int depth) {
  if (depth > 8 || pos >= data.size()) return false;
  unsigned char first = static_cast<unsigned char>(data[pos++]);
  int major = first >> 5;
  unsigned long long arg = first & 31;
  if (arg == 24) {
    if (pos >= data.size()) return false;
    arg = static_cast<unsigned char>(data[pos++]);
  } else if (arg == 25) {
    if (pos + 2 > data.size()) return false;
    arg = (static_cast<unsigned long long>(
               static_cast<unsigned char>(data[pos])) << 8) |
          static_cast<unsigned char>(data[pos + 1]);
    pos += 2;
  } else if (arg == 26) {
    if (pos + 4 > data.size()) return false;
    arg = 0;
    for (int k = 0; k < 4; k++)
      arg = (arg << 8) | static_cast<unsigned char>(data[pos++]);
  } else if (arg == 27) {
    if (pos + 8 > data.size()) return false;
    arg = 0;
    for (int k = 0; k < 8; k++)
      arg = (arg << 8) | static_cast<unsigned char>(data[pos++]);
  } else if (arg > 27) {
    return false;
  }
  switch (major) {
    case 0:
      out.type = Cbor::Int;
      out.i = static_cast<long long>(arg);
      return true;
    case 1:
      out.type = Cbor::Int;
      out.i = -1 - static_cast<long long>(arg);
      return true;
    case 2:
    case 3: {
      if (arg > data.size() || pos + arg > data.size()) return false;
      out.type = major == 2 ? Cbor::Bytes : Cbor::Text;
      out.s = data.substr(pos, static_cast<size_t>(arg));
      pos += static_cast<size_t>(arg);
      return true;
    }
    case 4: {
      if (arg > 100) return false;
      out.type = Cbor::Array;
      for (unsigned long long k = 0; k < arg; k++) {
        Cbor item;
        if (!parseCbor(data, pos, item, depth + 1)) return false;
        out.arr.push_back(item);
      }
      return true;
    }
    case 5: {
      if (arg > 100) return false;
      out.type = Cbor::Map;
      for (unsigned long long k = 0; k < arg; k++) {
        Cbor key, value;
        if (!parseCbor(data, pos, key, depth + 1) ||
            !parseCbor(data, pos, value, depth + 1))
          return false;
        out.map.emplace_back(key, value);
      }
      return true;
    }
    default:
      out.type = Cbor::Other;
      return true;
  }
}
// Parses authenticator data. When attested data is present and asked
// for, also returns the credential id and COSE EC2 x and y.
static bool parseAuthData(const std::string& authData,
                          const std::string& rpId, int& flags,
                          unsigned long long& counter,
                          std::string* credId, std::string* x,
                          std::string* y) {
  if (authData.size() < 37) return false;
  if (!constantTimeEqual(authData.substr(0, 32), sha256(rpId))) return false;
  flags = static_cast<unsigned char>(authData[32]);
  if (!(flags & 0x01)) return false;  // user presence required
  counter = 0;
  for (int k = 0; k < 4; k++)
    counter = (counter << 8) |
              static_cast<unsigned char>(authData[33 + k]);
  if (!credId) return true;
  if (!(flags & 0x40)) return false;  // attested credential data
  if (authData.size() < 37 + 16 + 2) return false;
  size_t pos = 37 + 16;
  size_t credLen =
      (static_cast<size_t>(static_cast<unsigned char>(authData[pos])) << 8) |
      static_cast<unsigned char>(authData[pos + 1]);
  pos += 2;
  if (credLen == 0 || credLen > 256 || pos + credLen > authData.size())
    return false;
  *credId = authData.substr(pos, credLen);
  pos += credLen;
  Cbor cose;
  if (!parseCbor(authData, pos, cose, 0) || cose.type != Cbor::Map)
    return false;
  const Cbor* kty = cose.findInt(1);
  const Cbor* alg = cose.findInt(3);
  const Cbor* crv = cose.findInt(-1);
  const Cbor* cx = cose.findInt(-2);
  const Cbor* cy = cose.findInt(-3);
  if (!kty || kty->type != Cbor::Int || kty->i != 2) return false;
  if (alg && (alg->type != Cbor::Int || alg->i != -7)) return false;
  if (crv && (crv->type != Cbor::Int || crv->i != 1)) return false;
  if (!cx || cx->type != Cbor::Bytes || cx->s.size() != 32) return false;
  if (!cy || cy->type != Cbor::Bytes || cy->s.size() != 32) return false;
  if (x) *x = cx->s;
  if (y) *y = cy->s;
  return true;
}
static bool parseClientData(const std::string& clientDataJson,
                            const std::string& expectedType,
                            const std::string& expectedOrigin,
                            std::string& challengeB64) {
  Json data;
  JsonParser parser(clientDataJson);
  if (!parser.parse(data) || data.type != Json::Obj) return false;
  if (data.getStr("type") != expectedType) return false;
  if (data.getStr("origin") != expectedOrigin) return false;
  challengeB64 = data.getStr("challenge");
  return !challengeB64.empty() && challengeB64.size() <= 200;
}
// Caller holds g_dbMutex. Does not save.
static std::string createPasskeyChallengeLocked(const std::string& userId,
                                                const std::string& purpose,
                                                const std::string& rpId,
                                                long long reauthAt = 0) {
  pruneAuthExtrasLocked();
  std::string bytes = randomBytes(32);
  Json data = Json::object();
  data.set("purpose", Json::string(purpose));
  data.set("userId", Json::string(userId));
  data.set("rpId", Json::string(rpId));
  data.set("expires", Json::number(static_cast<double>(nowSec() + 300)));
  data.set("reauthAt", Json::number(static_cast<double>(reauthAt)));
  Extra extra;
  extra.id = makeId("x");
  extra.kind = "passkey_challenge";
  extra.ownerId = userId;
  extra.targetId = toHex(sha256(bytes));
  extra.dataJson = jsonStringify(data);
  extra.created = extra.updated = nowMs();
  g_db.extras.push_back(extra);
  return b64UrlEncode(bytes);
}
// Caller holds g_dbMutex. Single use: the challenge is removed whether
// or not the rest of the ceremony succeeds. Does not save.
static bool consumePasskeyChallengeLocked(const std::string& challengeB64,
                                          const std::string& purpose,
                                          const std::string& rpId,
                                          std::string& boundUserId,
                                          long long* reauthAt = nullptr) {
  std::string bytes;
  if (!b64UrlDecode(challengeB64, bytes) || bytes.size() != 32) return false;
  std::string target = toHex(sha256(bytes));
  for (size_t i = 0; i < g_db.extras.size(); i++) {
    Extra& extra = g_db.extras[i];
    if (extra.kind != "passkey_challenge" || extra.targetId != target)
      continue;
    Json data;
    extraData(extra, data);
    boundUserId = data.getStr("userId");
    if (reauthAt) *reauthAt = data.getInt("reauthAt");
    bool ok = data.getStr("purpose") == purpose &&
              data.getStr("rpId") == rpId &&
              data.getInt("expires") > nowSec();
    g_db.extras.erase(g_db.extras.begin() + static_cast<long>(i));
    return ok;
  }
  return false;
}
static std::string normalizeQrCode(const std::string& raw) {
  std::string out;
  for (char c : raw) {
    if (c == '-' || c == ' ') continue;
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    out += c;
  }
  return out;
}

// Accepts both the flat contract shape {id,response:{...}} and a
// nested credential object {credential:{id,response:{...}}}.
static bool normalizePasskeyBody(const Json& body, std::string& credId,
                                 Json& response) {
  const Json* credential = body.find("credential");
  const Json* outer = body.find("response");
  const Json* holder = nullptr;
  if (credential && credential->type == Json::Obj &&
      credential->find("response"))
    holder = credential;
  else if (outer && outer->type == Json::Obj && outer->find("response") &&
           outer->find("response")->type == Json::Obj)
    holder = outer;
  if (holder) {
    credId = trim(holder->getStr("id", holder->getStr("rawId")));
    response = *holder->find("response");
    return response.type == Json::Obj;
  }
  credId = trim(body.getStr("id", body.getStr("rawId")));
  if (!outer || outer->type != Json::Obj) return false;
  response = *outer;
  return true;
}
static bool handleAuthPublic(const Request& req, Response& out) {
  const std::string& route = req.path;
  const std::string& method = req.method;
  static const char* routes[] = {
      "/api/auth/accounts", "/api/auth/accounts/switch",
      "/api/auth/accounts/remove", "/api/auth/password-reset",
      "/api/auth/reset-password", "/api/auth/magic/request",
      "/api/auth/magic/consume", "/api/auth/qr/start",
      "/api/auth/qr/status", "/api/auth/qr/claim",
      "/api/auth/passkey/login/options", "/api/auth/passkey/login/verify",
      "/api/auth/passkeys/login/options", "/api/auth/passkeys/login/verify",
      "/api/push/vapid"};
  bool known = false;
  for (auto* r : routes) if (route == r) known = true;
  if (!known) return false;
  auto query = parseQuery(req.query);
  Json body;
  if (method == "POST") {
    if (!checkOrigin(req)) {
      out = errorResponse(403, "Invalid security token. Reload Hacko and try again.");
      return true;
    }
    if (!parseJsonBody(req, body)) {
      out = errorResponse(400, "Invalid request.");
      return true;
    }
  }

  if (route == "/api/push/vapid" && method == "GET") {
    std::string publicKey, privatePem;
    bool created = false;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!ensureVapidLocked(publicKey, privatePem, created)) {
        out = errorResponse(500, "Push is not available.");
        return true;
      }
      if (created) saveDbLocked();
    }
    Json root = Json::object();
    root.set("publicKey", Json::string(publicKey));
    root.set("configured", Json::boolean(true));
    out = jsonResponse(200, root);
    return true;
  }

  if (route == "/api/auth/accounts" && method == "GET") {
    std::string activeHash;
    std::string activeToken = req.cookie("hacko_session");
    if (isHexToken(activeToken)) activeHash = toHex(sha256(activeToken));
    Json accounts = Json::array();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      std::vector<Json> entries;
      for (auto& kv : req.cookies) {
        const std::string prefix = "hacko_acct_";
        if (kv.first.rfind(prefix, 0) != 0) continue;
        std::string userId = kv.first.substr(prefix.size());
        if (!validRoomId(userId) || !isHexToken(kv.second)) continue;
        std::string hash = toHex(sha256(kv.second));
        auto it = g_db.sessions.find(hash);
        if (it == g_db.sessions.end() || it->second.userId != userId ||
            it->second.expires <= nowSec())
          continue;
        const User* user = findUserLocked(userId);
        if (!user || user->bot || user->banned) continue;
        Json entry = Json::object();
        entry.set("id", Json::string(user->id));
        entry.set("username", Json::string(user->username));
        entry.set("displayName", Json::string(
            user->displayName.empty() ? user->username : user->displayName));
        entry.set("avatarColor", Json::string(user->avatarColor));
        entry.set("expires",
                  Json::number(static_cast<double>(it->second.expires)));
        entry.set("current", Json::boolean(hash == activeHash));
        entries.push_back(entry);
      }
      std::sort(entries.begin(), entries.end(),
                [](const Json& a, const Json& b) {
                  if (a.getBool("current") != b.getBool("current"))
                    return a.getBool("current");
                  return a.getStr("username") < b.getStr("username");
                });
      for (auto& entry : entries) accounts.arr.push_back(entry);
    }
    Json root = Json::object();
    root.set("accounts", accounts);
    out = jsonResponse(200, root);
    return true;
  }

  if (route == "/api/auth/accounts/switch" && method == "POST") {
    std::string accountId = trim(body.getStr("accountId", body.getStr("id")));
    std::string token = req.cookie("hacko_acct_" + accountId);
    std::string csrfCookie = req.cookie("hacko_csrf_" + accountId);
    std::string csrfHeader = req.header("x-csrf-token");
    if (!validRoomId(accountId) || !isHexToken(token) ||
        !isHexToken(csrfCookie) || !isHexToken(csrfHeader) ||
        !constantTimeEqual(csrfCookie, csrfHeader)) {
      out = errorResponse(401, "That account is not remembered here.");
      return true;
    }
    std::lock_guard<std::mutex> lock(g_dbMutex);
    std::string hash = toHex(sha256(token));
    auto it = g_db.sessions.find(hash);
    if (it == g_db.sessions.end() || it->second.userId != accountId ||
        it->second.expires <= nowSec() ||
        !constantTimeEqual(toHex(sha256(csrfHeader)), it->second.csrfHash)) {
      out = errorResponse(401, "That account is not remembered here.");
      return true;
    }
    const User* user = findUserLocked(accountId);
    if (!user || user->bot || user->banned) {
      out = errorResponse(401, "That account is not remembered here.");
      return true;
    }
    long long maxAge = std::max(0LL, it->second.expires - nowSec());
    Json root = stateForLocked(*user);
    root.set("sessionExpires",
             Json::number(static_cast<double>(it->second.expires)));
    root.set("remember", Json::boolean(maxAge > 8LL * 24 * 3600));
    out = jsonResponse(200, root);
    out.headers = {
        {"Set-Cookie", "hacko_session=" + token + cookieFlags(true, maxAge)},
        {"Set-Cookie", "hacko_csrf=" + csrfCookie + cookieFlags(false, maxAge)}};
    audit("account_switch", req.ip, user->username);
    return true;
  }

  if (route == "/api/auth/accounts/remove" && method == "POST") {
    std::string accountId = trim(body.getStr("accountId", body.getStr("id")));
    std::string token = req.cookie("hacko_acct_" + accountId);
    std::string csrfCookie = req.cookie("hacko_csrf_" + accountId);
    std::string csrfHeader = req.header("x-csrf-token");
    bool proof = validRoomId(accountId) && isHexToken(token) &&
                 isHexToken(csrfCookie) && isHexToken(csrfHeader) &&
                 constantTimeEqual(csrfCookie, csrfHeader);
    AuthContext auth = authenticate(req);
    bool selfAuth = auth.ok && auth.user.id == accountId &&
                    checkCsrf(req, &auth);
    if (!proof && !selfAuth) {
      out = errorResponse(401, "That account is not remembered here.");
      return true;
    }
    bool wasCurrent = auth.ok && auth.user.id == accountId;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      bool revoked = false;
      if (proof) {
        std::string hash = toHex(sha256(token));
        auto it = g_db.sessions.find(hash);
        if (it != g_db.sessions.end() && it->second.userId == accountId &&
            constantTimeEqual(toHex(sha256(csrfHeader)),
                              it->second.csrfHash)) {
          g_db.sessions.erase(it);
          revoked = true;
        }
      }
      if (!revoked && selfAuth) {
        g_db.sessions.erase(auth.sessionHash);
        revoked = true;
      }
      if (!revoked) {
        out = errorResponse(401, "That account is not remembered here.");
        return true;
      }
      saveDbLocked();
    }
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    out = jsonResponse(200, root);
    out.headers = clearAccountCookies(accountId);
    if (wasCurrent) {
      out.headers.push_back(
          {"Set-Cookie", "hacko_session=" + cookieFlags(true, 0)});
      out.headers.push_back(
          {"Set-Cookie", "hacko_csrf=" + cookieFlags(false, 0)});
    }
    audit("account_removed", req.ip, accountId);
    return true;
  }

  if ((route == "/api/auth/password-reset" ||
       route == "/api/auth/reset-password") && method == "POST") {
    if (!rateAllow("password-reset-ip:" + clientIp(req), 20, 600)) {
      out = errorResponse(429, "Too many attempts. Try again later.");
      return true;
    }
    std::string code = normalizeResetCode(
        body.getStr("code", body.getStr("token")));
    std::string password =
        body.getStr("password", body.getStr("newPassword"));
    if (!validPassword(password)) {
      out = errorResponse(400,
                          "Password must be at least 8 characters.");
      return true;
    }
    if (!rateAllow("password-reset-code:" +
                       toHex(sha256(code)).substr(0, 16),
                   10, 600)) {
      out = errorResponse(429, "Too many attempts. Try again later.");
      return true;
    }
    std::string salt = randomBytes(16);
    std::string hash =
        pbkdf2Sha256(password, salt, PBKDF2_ITERATIONS, 32);
    std::string username;
    bool done = false;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      prunePasswordResetsLocked();
      std::string codeHash = toHex(sha256(code));
      Extra* found = nullptr;
      Json foundData;
      if (code.size() == 16) {
        for (auto& extra : g_db.extras) {
          if (extra.kind != "password_reset") continue;
          Json data;
          if (!extraData(extra, data)) continue;
          if (constantTimeEqual(data.getStr("codeHash"), codeHash)) {
            found = &extra;
            foundData = data;
            break;
          }
        }
      }
      User* target = found ? findUserMutLocked(found->ownerId) : nullptr;
      if (found && target && !target->bot && !target->banned &&
          foundData.getInt("usedAt") == 0 &&
          foundData.getInt("expiresAt") > nowMs()) {
        target->saltHex = toHex(salt);
        target->hashHex = toHex(hash);
        target->iterations = PBKDF2_ITERATIONS;
        username = target->username;
        std::string targetId = target->id;
        notePasswordChangedLocked(targetId);
        foundData.set("usedAt",
                      Json::number(static_cast<double>(nowMs())));
        found->dataJson = jsonStringify(foundData);
        found->updated = nowMs();
        g_db.extras.erase(
            std::remove_if(g_db.extras.begin(), g_db.extras.end(),
                [&](const Extra& extra) {
                  if (extra.kind != "password_reset" ||
                      extra.ownerId != targetId ||
                      extra.id == found->id)
                    return false;
                  Json data;
                  return !extraData(extra, data) ||
                         data.getInt("usedAt") == 0;
                }),
            g_db.extras.end());
        revokeUserCredentialsLocked(targetId);
        queueAuditEventLocked("password_reset_used", targetId,
                              "user=" + username);
        saveDbLocked();
        done = true;
      } else {
        saveDbLocked();
      }
    }
    if (!done) {
      audit("password_reset_failed", req.ip, "");
      out = errorResponse(401,
                          "That reset code is not valid any more.");
      return true;
    }
    audit("password_reset_used", req.ip, username);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("message", Json::string(
        "Password changed. Log in with your new password."));
    out = jsonResponse(200, root);
    out.headers = {{"Set-Cookie", "hacko_session=" + cookieFlags(true, 0)},
                   {"Set-Cookie", "hacko_csrf=" + cookieFlags(false, 0)}};
    return true;
  }

  if (route == "/api/auth/magic/request" && method == "POST") {
    std::string username = toLower(trim(body.getStr("username")));
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("message", Json::string(
        "If that account exists, a sign in link was made."));
    bool allowed = rateAllow("magic-ip:" + clientIp(req), 10, 600) &&
                   rateAllow("magic-user:" + username, 5, 600);
    if (allowed && validUsername(username)) {
      std::string token = randomHex(32);
      std::string usernameForAudit;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        pruneAuthExtrasLocked();
        std::string userId = userIdByUsernameIndexLocked(username);
        const User* user = userId.empty() ? nullptr : findUserLocked(userId);
        if (user && !user->bot && !user->banned) {
          Json data = Json::object();
          // Hash only. The plain token is never stored, returned
          // or logged; delivery is out of band.
          data.set("tokenHash", Json::string(toHex(sha256(token))));
          data.set("username", Json::string(user->username));
          data.set("expires",
                   Json::number(static_cast<double>(nowSec() + 900)));
          data.set("used", Json::boolean(false));
          Extra extra;
          extra.id = makeId("x");
          extra.kind = "magic_link";
          extra.ownerId = user->id;
          extra.targetId = toHex(sha256(token)).substr(0, 32);
          extra.dataJson = jsonStringify(data);
          extra.created = extra.updated = nowMs();
          g_db.extras.push_back(extra);
          queueAuditEventLocked("magic_link_created", user->id,
                                "user=" + user->username);
          saveDbLocked();
          usernameForAudit = user->username;
        }
      }
      if (!usernameForAudit.empty())
        auditDetail("magic_link_created", "user=" + usernameForAudit);
    }
    out = jsonResponse(200, root);
    return true;
  }

  if (route == "/api/auth/magic/consume" && method == "POST") {
    if (!rateAllow("magic-consume-ip:" + clientIp(req), 30, 600)) {
      out = errorResponse(429, "Too many attempts. Try again later.");
      return true;
    }
    std::string token = trim(body.getStr("token"));
    if (!isHexToken(token)) {
      out = errorResponse(401, "That sign in link is not valid.");
      return true;
    }
    std::string hash = toHex(sha256(token));
    std::lock_guard<std::mutex> lock(g_dbMutex);
    pruneAuthExtrasLocked();
    Extra* found = nullptr;
    Json foundData;
    for (auto& extra : g_db.extras) {
      if (extra.kind != "magic_link") continue;
      Json data;
      if (!extraData(extra, data)) continue;
      if (constantTimeEqual(data.getStr("tokenHash"), hash)) {
        found = &extra;
        foundData = data;
        break;
      }
    }
    if (!found || foundData.getBool("used") ||
        foundData.getInt("expires") <= nowSec()) {
      out = errorResponse(401, "That sign in link is not valid.");
      return true;
    }
    const User* user = findUserLocked(found->ownerId);
    if (!user || user->bot || user->banned) {
      out = errorResponse(401, "That sign in link is not valid.");
      return true;
    }
    User userCopy = *user;
    std::string foundId = found->id;
    // Same gates as password login: auth policy and TOTP. A failed
    // TOTP check does not burn the link, so the user can retry with
    // their code.
    {
      AuthPolicy policy = loadAuthPolicyLocked();
      if (userCopy.role != "owner" && policy.require2fa &&
          !userCopy.totpEnabled) {
        out = errorResponse(403,
            "Two factor sign in is required. Ask an admin for help.");
        return true;
      }
      if (userCopy.role != "owner" && policy.passwordExpiryDays > 0) {
        long long changedAt = passwordChangedAtLocked(userCopy);
        if (changedAt > 0 &&
            nowMs() > changedAt +
                policy.passwordExpiryDays * 24LL * 3600 * 1000) {
          out = errorResponse(403,
              "Your password has expired. Ask an admin to reset it.");
          return true;
        }
      }
      if (userCopy.totpEnabled) {
        std::string code = body.getStr("totp");
        if (code.empty()) code = body.getStr("code");
        if (!checkTotpLocked(userCopy.id, userCopy.totpSecretEnc,
                             code, true)) {
          saveDbLocked();
          out = errorResponse(401, "Enter your 2FA code.");
          return true;
        }
      }
    }
    found = nullptr;
    for (auto& extra : g_db.extras)
      if (extra.kind == "magic_link" && extra.id == foundId) found = &extra;
    if (!found) {
      out = errorResponse(401, "That sign in link is not valid.");
      return true;
    }
    foundData.set("used", Json::boolean(true));
    foundData.set("usedAt", Json::number(static_cast<double>(nowMs())));
    jsonRemoveKey(foundData, "tokenEnc");
    found->dataJson = jsonStringify(foundData);
    found->updated = nowMs();
    recordLoginLocked(userCopy.id, userCopy.username, req.ip, true);
    out = sessionStateResponseLocked(userCopy, body, 200);
    audit("magic_login", req.ip, userCopy.username);
    return true;
  }

  if (route == "/api/auth/qr/start" && method == "POST") {
    if (!rateAllow("qr-start-ip:" + clientIp(req), 20, 600)) {
      out = errorResponse(429, "Too many attempts. Try again later.");
      return true;
    }
    static const char* alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    std::string code;
    std::string bytes = randomBytes(8);
    for (int i = 0; i < 8; i++)
      code += alphabet[static_cast<unsigned char>(bytes[i]) % 31];
    std::string id = makeId("qr");
    std::string secret = randomHex(32);
    long long expires = nowSec() + 300;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      pruneAuthExtrasLocked();
      Json data = Json::object();
      data.set("secretHash", Json::string(toHex(sha256(secret))));
      data.set("codeHash", Json::string(toHex(sha256(code))));
      data.set("status", Json::string("pending"));
      data.set("expires", Json::number(static_cast<double>(expires)));
      Extra extra;
      extra.id = id;
      extra.kind = "qr_login";
      extra.targetId = id;
      extra.dataJson = jsonStringify(data);
      extra.created = extra.updated = nowMs();
      g_db.extras.push_back(extra);
      saveDbLocked();
    }
    std::string shown = code.substr(0, 4) + "-" + code.substr(4);
    Json root = Json::object();
    root.set("id", Json::string(id));
    root.set("secret", Json::string(secret));
    root.set("code", Json::string(shown));
    root.set("url", Json::string("/?qrCode=" + shown));
    root.set("expires", Json::number(static_cast<double>(expires)));
    out = jsonResponse(200, root);
    return true;
  }

  if (route == "/api/auth/qr/status" && method == "GET") {
    std::string id = query.count("id") ? query.at("id") : "";
    std::string secret = query.count("secret") ? query.at("secret") : "";
    std::lock_guard<std::mutex> lock(g_dbMutex);
    for (auto& extra : g_db.extras) {
      if (extra.kind != "qr_login" || extra.id != id) continue;
      Json data;
      if (!extraData(extra, data)) break;
      if (!constantTimeEqual(data.getStr("secretHash"),
                             toHex(sha256(secret)))) {
        out = errorResponse(401, "That code is not valid.");
        return true;
      }
      std::string status = data.getStr("status", "pending");
      if (data.getInt("expires") <= nowSec() && status == "pending")
        status = "expired";
      Json root = Json::object();
      root.set("status", Json::string(status));
      root.set("expires",
               Json::number(static_cast<double>(data.getInt("expires"))));
      out = jsonResponse(200, root);
      return true;
    }
    out = errorResponse(404, "That code is not valid.");
    return true;
  }

  if (route == "/api/auth/qr/claim" && method == "POST") {
    if (!rateAllow("qr-claim-ip:" + clientIp(req), 30, 600)) {
      out = errorResponse(429, "Too many attempts. Try again later.");
      return true;
    }
    std::string id = trim(body.getStr("id"));
    std::string secret = trim(body.getStr("secret"));
    std::lock_guard<std::mutex> lock(g_dbMutex);
    pruneAuthExtrasLocked();
    for (auto& extra : g_db.extras) {
      if (extra.kind != "qr_login" || extra.id != id) continue;
      Json data;
      if (!extraData(extra, data)) break;
      if (!constantTimeEqual(data.getStr("secretHash"),
                             toHex(sha256(secret))) ||
          data.getStr("status") != "approved" ||
          data.getInt("expires") <= nowSec()) {
        out = errorResponse(401, "That sign in is not approved.");
        return true;
      }
      const User* user = findUserLocked(data.getStr("approvedBy"));
      if (!user || user->bot || user->banned) {
        out = errorResponse(401, "That sign in is not approved.");
        return true;
      }
      User userCopy = *user;
      data.set("status", Json::string("claimed"));
      extra.dataJson = jsonStringify(data);
      extra.updated = nowMs();
      recordLoginLocked(userCopy.id, userCopy.username, req.ip, true);
      out = sessionStateResponseLocked(userCopy, body, 200);
      audit("qr_login", req.ip, userCopy.username);
      return true;
    }
    out = errorResponse(401, "That sign in is not approved.");
    return true;
  }

  if ((route == "/api/auth/passkey/login/options" ||
       route == "/api/auth/passkeys/login/options") && method == "POST") {
    if (!rateAllow("passkey-ip:" + clientIp(req), 30, 600)) {
      out = errorResponse(429, "Too many attempts. Try again later.");
      return true;
    }
    std::string username = toLower(trim(body.getStr("username")));
    std::string rpId = rpIdFromRequest(req);
    Json allow = Json::array();
    std::string challenge;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      std::string userId;
      if (!username.empty() && validUsername(username)) {
        std::string foundId = userIdByUsernameIndexLocked(username);
        const User* user =
            foundId.empty() ? nullptr : findUserLocked(foundId);
        if (user && !user->bot && !user->banned) {
          userId = user->id;
          for (auto& extra : g_db.extras) {
            if (extra.kind != "passkey_credential" ||
                extra.ownerId != user->id)
              continue;
            Json data;
            if (!extraData(extra, data)) continue;
            Json cred = Json::object();
            cred.set("type", Json::string("public-key"));
            cred.set("id", Json::string(data.getStr("credId")));
            allow.arr.push_back(cred);
          }
        }
      }
      challenge = createPasskeyChallengeLocked(userId, "login", rpId);
      saveDbLocked();
    }
    Json root = Json::object();
    root.set("challenge", Json::string(challenge));
    root.set("rpId", Json::string(rpId));
    root.set("allowCredentials", allow);
    root.set("timeout", Json::number(300000));
    root.set("userVerification", Json::string("preferred"));
    out = jsonResponse(200, root);
    return true;
  }

  if ((route == "/api/auth/passkey/login/verify" ||
       route == "/api/auth/passkeys/login/verify") && method == "POST") {
    if (!rateAllow("passkey-ip:" + clientIp(req), 30, 600)) {
      out = errorResponse(429, "Too many attempts. Try again later.");
      return true;
    }
    Json responseJson;
    std::string credIdB64;
    if (!normalizePasskeyBody(body, credIdB64, responseJson)) {
      out = errorResponse(400, "Passkey reply is not valid.");
      return true;
    }
    const Json* response = &responseJson;
    std::string clientDataJson, authData, signature;
    if (!b64UrlDecode(response->getStr("clientDataJSON"), clientDataJson) ||
        !b64UrlDecode(response->getStr("authenticatorData"), authData) ||
        !b64UrlDecode(response->getStr("signature"), signature) ||
        credIdB64.empty()) {
      out = errorResponse(400, "Passkey reply is not valid.");
      return true;
    }
    std::string challengeB64;
    if (!parseClientData(clientDataJson, "webauthn.get",
                         originFromRequest(req), challengeB64)) {
      out = errorResponse(401, "Passkey sign in failed.");
      return true;
    }
    std::string rpId = rpIdFromRequest(req);
    int flags = 0;
    unsigned long long counter = 0;
    if (!parseAuthData(authData, rpId, flags, counter, nullptr, nullptr,
                       nullptr)) {
      out = errorResponse(401, "Passkey sign in failed.");
      return true;
    }
    std::lock_guard<std::mutex> lock(g_dbMutex);
    std::string boundUserId;
    if (!consumePasskeyChallengeLocked(challengeB64, "login", rpId,
                                       boundUserId)) {
      saveDbLocked();
      out = errorResponse(401, "Passkey sign in failed.");
      return true;
    }
    Extra* credential = nullptr;
    Json credData;
    for (auto& extra : g_db.extras) {
      if (extra.kind != "passkey_credential") continue;
      Json data;
      if (!extraData(extra, data)) continue;
      if (data.getStr("credId") == credIdB64) {
        credential = &extra;
        credData = data;
        break;
      }
    }
    if (!credential ||
        (!boundUserId.empty() && credential->ownerId != boundUserId)) {
      saveDbLocked();
      out = errorResponse(401, "Passkey sign in failed.");
      return true;
    }
    std::string userHandle = response->getStr("userHandle");
    if (!userHandle.empty()) {
      std::string handleBytes;
      std::string handleId;
      if (b64UrlDecode(userHandle, handleBytes)) handleId = handleBytes;
      if (handleId != credential->ownerId && userHandle != credential->ownerId) {
        saveDbLocked();
        out = errorResponse(401, "Passkey sign in failed.");
        return true;
      }
    }
    const User* user = findUserLocked(credential->ownerId);
    if (!user || user->bot || user->banned) {
      saveDbLocked();
      out = errorResponse(401, "Passkey sign in failed.");
      return true;
    }
    long long storedCounter = credData.getInt("counter");
    if (storedCounter > 0 && counter > 0 &&
        counter <= static_cast<unsigned long long>(storedCounter)) {
      saveDbLocked();
      out = errorResponse(401, "Passkey sign in failed.");
      return true;
    }
    std::string xB64, yB64, x, y;
    if (!decryptField(credData.getStr("xEnc"), xB64) ||
        !decryptField(credData.getStr("yEnc"), yB64) ||
        !b64UrlDecode(xB64, x) || !b64UrlDecode(yB64, y) ||
        !verifyEs256(x, y, authData + sha256(clientDataJson), signature)) {
      saveDbLocked();
      audit("passkey_login_failed", req.ip, user->username);
      out = errorResponse(401, "Passkey sign in failed.");
      return true;
    }
    User userCopy = *user;
    credData.set("counter", Json::number(static_cast<double>(counter)));
    credData.set("lastUsed", Json::number(static_cast<double>(nowMs())));
    credential->dataJson = jsonStringify(credData);
    credential->updated = nowMs();
    recordLoginLocked(userCopy.id, userCopy.username, req.ip, true);
    out = sessionStateResponseLocked(userCopy, body, 200);
    audit("passkey_login", req.ip, userCopy.username);
    return true;
  }

  out = errorResponse(405, "Method not allowed.");
  return true;
}

// Caller holds g_dbMutex.
static bool inviteOnlySignup() { return inviteOnlyEffectiveLocked(); }
static const char* inviteSignupError(const std::string& code) {
  return trim(code).empty()
      ? "Sign up is invite only. Open your invite link, or paste the "
        "invite code."
      : "That invite code is not valid, has expired, or has been used "
        "up. Ask for a new invite link.";
}
// Caller holds g_dbMutex. With HACKO_INVITE_ONLY=1, signup after the
// first account needs a live channel invite code (inviteCode /
// invite / code) or an unused external invite token. Consumes the
// invite and joins its org and channel when userId is given. An org
// join code (the /join/<code> link) also works here and joins that
// org. The first real account (owner bootstrap) is always allowed.
static bool signupInviteOkLocked(const std::string& code,
                                 const std::string& userId,
                                 bool consume) {
  bool anyReal = false;
  for (auto& u : g_db.users) if (!u.bot) anyReal = true;
  if (!anyReal) return true;
  if (code.empty() || code.size() > 200) return false;
  ensureOrgsLocked();
  for (auto& invite : g_db.invites) {
    if (!constantTimeEqual(invite.code, code)) continue;
    if (invite.expiresAt > 0 && invite.expiresAt <= nowMs()) return false;
    if (invite.maxUses > 0 && invite.uses >= invite.maxUses) return false;
    if (consume) {
      invite.uses++;
      if (!userId.empty()) {
        std::string orgId = !invite.orgId.empty()
            ? invite.orgId
            : channelOrgIdLocked(invite.channelId);
        addOrgMemberLocked(orgId, userId);
        Channel* channel = findChannelMutLocked(invite.channelId);
        if (channel) {
          materializeMembersLocked(*channel);
          if (!containsId(channel->members, userId))
            channel->members.push_back(userId);
        }
      }
    }
    return true;
  }
  std::string hash = toHex(sha256(code));
  for (auto& extra : g_db.extras) {
    if (extra.kind != "external_invite") continue;
    Json data;
    if (!extraData(extra, data)) continue;
    std::string stored = data.getStr("tokenHash");
    if (stored.empty() || !constantTimeEqual(stored, hash)) continue;
    long long expiresAt = data.getInt("expiresAt");
    long long maxUses = data.getInt("maxUses");
    if (maxUses <= 0) maxUses = 1;
    if (maxUses > 25) maxUses = 25;
    long long uses = data.getInt("uses");
    if (uses <= 0 && !data.getStr("usedBy").empty()) uses = 1;
    if (data.getStr("status") == "revoked" || uses >= maxUses ||
        (expiresAt > 0 && expiresAt <= nowMs()))
      return false;
    if (consume) {
      data.set("uses", Json::number(static_cast<double>(uses + 1)));
      Json usedIds = Json::array();
      const Json* oldIds = data.find("usedByIds");
      if (oldIds && oldIds->type == Json::Arr) usedIds = *oldIds;
      if (!userId.empty()) usedIds.arr.push_back(Json::string(userId));
      data.set("usedByIds", usedIds);
      data.set("usedBy", Json::string(userId));
      data.set("acceptedBy", Json::string(userId));
      data.set("status", Json::string(
          uses + 1 >= maxUses ? "accepted" : "pending"));
      data.set("usedAt", Json::number(static_cast<double>(nowMs())));
      extra.dataJson = jsonStringify(data);
      extra.updated = nowMs();
      if (!userId.empty()) {
        std::string orgId = !data.getStr("orgId").empty()
            ? data.getStr("orgId")
            : channelOrgIdLocked(extra.room);
        addOrgMemberLocked(orgId, userId);
        Channel* channel = findChannelMutLocked(extra.room);
        if (channel) {
          materializeMembersLocked(*channel);
          if (!containsId(channel->members, userId))
            channel->members.push_back(userId);
        }
      }
    }
    return true;
  }
  // Org join code: joins that org, no channel, no use limit.
  std::string orgCode = toLower(trim(code));
  for (auto& org : loadOrgsLocked()) {
    if (org.code.empty() || !constantTimeEqual(org.code, orgCode))
      continue;
    if (consume && !userId.empty())
      addOrgMemberLocked(org.id, userId);
    return true;
  }
  return false;
}
static Response handleSignup(const Request& req) {
  if (!loadtestOk(req.ip, req.header("x-hacko-loadtest")) &&
      (!rateAllow("signup-ip:" + clientIp(req), 10, 3600) ||
       !rateAllow("auth-ip:" + clientIp(req), 30, 600))) {
    audit("signup_rate_limited", req.ip, "");
    return errorResponse(429, "Too many attempts. Try again later.");
  }
  Json body;
  if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
  std::string username = toLower(trim(body.getStr("username")));
  std::string password = body.getStr("password");
  std::string displayName = trim(body.getStr("displayName"));
  std::string email = trim(body.getStr("email"));
  if (displayName.empty()) displayName = username;
  if (!validUsername(username))
    return errorResponse(400, "Username must be 2 to 24 characters: letters, numbers, dots, dashes or underscores.");
  if (!validPassword(password))
    return errorResponse(400, "Password must be at least 8 characters.");
  if (!validDisplayName(displayName))
    return errorResponse(400, "Display name is not valid.");
  if (!validEmail(email))
    return errorResponse(400, "Email is not valid.");
  std::string inviteCode = trim(body.getStr("inviteCode",
      body.getStr("invite", body.getStr("code"))));
  bool isLoadtestUser = loadtestOk(req.ip,
      req.header("x-hacko-loadtest")) &&
      username.rfind("loadtest_", 0) == 0;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!userIdByUsernameIndexLocked(username).empty())
      return errorResponse(409, "That username is taken.");
    // Open by default. A supplied invite or org code is still
    // checked and consumed, so join links work either way.
    if (!isLoadtestUser &&
        (inviteOnlySignup() || !inviteCode.empty()) &&
        !signupInviteOkLocked(inviteCode, "", false))
      return errorResponse(403, inviteSignupError(inviteCode));
    AuthPolicy policy = loadAuthPolicyLocked();
    if (!isLoadtestUser && !email.empty() &&
        !policy.approvedDomains.empty()) {
      std::string domain = toLower(email.substr(email.find('@') + 1));
      if (!containsId(policy.approvedDomains, domain))
        return errorResponse(403, "That email domain is not approved.");
    }
  }
  std::string salt = randomBytes(16);
  std::string hash = pbkdf2Sha256(password, salt, PBKDF2_ITERATIONS, 32);
  User user;
  user.id = makeId("u"); user.username = username; user.displayName = displayName;
  user.email = email;
  user.saltHex = toHex(salt); user.hashHex = toHex(hash);
  user.iterations = PBKDF2_ITERATIONS; user.created = nowMs();
  Response res;
  Json joined = Json::object();
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!userIdByUsernameIndexLocked(username).empty())
      return errorResponse(409, "That username is taken.");
    bool anyReal = false;
    for (auto& u : g_db.users) if (!u.bot) anyReal = true;
    user.role = anyReal ? "member" : "owner";
    syncAdminFlag(user);
    user.lastSeen = nowMs();
    if (!isLoadtestUser &&
        (inviteOnlySignup() || !inviteCode.empty()) &&
        !signupInviteOkLocked(inviteCode, user.id, true))
      return errorResponse(403, inviteSignupError(inviteCode));
    size_t messagesBefore = g_db.messages.size();
    g_db.users.push_back(user);
    ensureOrgsLocked();
    if (!g_db.workspaceWelcome.empty()) {
      std::string dm = dmRoomId("u_hacko", user.id);
      botMessageLocked(dm, g_db.workspaceWelcome);
    }
    notePasswordChangedLocked(user.id);
    res = sessionStateResponseLocked(user, body, 201);
    if (!saveSignupLocked(user.id, messagesBefore)) {
      // Never report a signup that SQL did not store: it would
      // look fine in memory, stay missing from SQL, and vanish
      // on restart.
      g_db.users.erase(std::remove_if(g_db.users.begin(),
          g_db.users.end(),
          [&](const User& u) { return u.id == user.id; }),
          g_db.users.end());
      for (auto it = g_db.sessions.begin();
           it != g_db.sessions.end();) {
        if (it->second.userId == user.id)
          it = g_db.sessions.erase(it);
        else
          ++it;
      }
      saveDbLocked();
      return errorResponse(500,
          "Could not save your account to the database. Try again.");
    }
    joined.set("user", publicUserLocked(user, onlineUsers()));
  }
  audit("signup", req.ip, username);
  broadcast("user_joined", joined, nullptr);
  return res;
}
static Response handleLogin(const Request& req) {
  if (!loadtestOk(req.ip, req.header("x-hacko-loadtest")) &&
      !rateAllow("auth-ip:" + clientIp(req), 30, 600)) {
    audit("login_rate_limited", req.ip, "");
    return errorResponse(429, "Too many attempts. Try again later.");
  }
  Json body;
  if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
  std::string username = toLower(trim(body.getStr("username")));
  std::string password = body.getStr("password");
  if (username.size() > 24 || password.size() > 128)
    return errorResponse(401, "Wrong username or password.");
  if (accountLocked(username)) {
    audit("login_locked", req.ip, username);
    return errorResponse(429, "Too many attempts. Try again later.");
  }
  User user;
  bool found = false;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    std::string userId = userIdByUsernameIndexLocked(username);
    const User* u = userId.empty() ? nullptr : findUserLocked(userId);
    if (u && !u->bot && u->username == username) { user = *u; found = true; }
  }
  bool ok = false;
  if (found) {
    std::string salt;
    fromHex(user.saltHex, salt);
    std::string attempt = pbkdf2Sha256(password, salt, user.iterations, 32);
    std::string expected;
    fromHex(user.hashHex, expected);
    ok = constantTimeEqual(attempt, expected);
  } else {
    // Same work as a real check so timing does not reveal accounts.
    pbkdf2Sha256(password, std::string(16, '\x5a'), PBKDF2_ITERATIONS, 32);
  }
  if (!ok) {
    accountFailure(username);
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      recordLoginLocked(found ? user.id : "", username, req.ip, false);
      if (found) {
        notifyInboxLocked(user.id, "login_failed",
                          "A sign in attempt failed for your account.");
        queueAuditEventLocked("login_failed", user.id,
                              "user=" + username + " ip=" + req.ip);
      }
      saveDbLocked();
    }
    audit("login_failed", req.ip, username);
    return errorResponse(401, "Wrong username or password.");
  }
  if (user.banned) {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    recordLoginLocked(user.id, username, req.ip, false);
    saveDbLocked();
    audit("login_deactivated", req.ip, username);
    return errorResponse(403, "This account is deactivated.");
  }
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    AuthPolicy policy = loadAuthPolicyLocked();
    if (user.role != "owner" && policy.require2fa && !user.totpEnabled) {
      recordLoginLocked(user.id, username, req.ip, false);
      saveDbLocked();
      audit("login_2fa_required", req.ip, username);
      return errorResponse(403, "Two factor sign in is required. Ask an admin for help.");
    }
    if (user.role != "owner" && policy.passwordExpiryDays > 0) {
      long long changedAt = passwordChangedAtLocked(user);
      if (changedAt > 0 &&
          nowMs() > changedAt + policy.passwordExpiryDays * 24LL * 3600 * 1000) {
        recordLoginLocked(user.id, username, req.ip, false);
        saveDbLocked();
        audit("login_password_expired", req.ip, username);
        return errorResponse(403, "Your password has expired. Ask an admin to reset it.");
      }
    }
  }
  if (user.totpEnabled) {
    std::string code = body.getStr("totp");
    if (code.empty()) code = body.getStr("code");
    bool totpOk;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      totpOk = checkTotpLocked(user.id, user.totpSecretEnc, code, true);
      if (!totpOk) {
        recordLoginLocked(user.id, username, req.ip, false);
        saveDbLocked();
      }
    }
    if (!totpOk) return errorResponse(401, "Enter your 2FA code.");
  }
  accountSuccess(username);
  Response res;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* fresh = findUserMutLocked(user.id);
    if (!fresh) return errorResponse(401, "Wrong username or password.");
    fresh->lastSeen = nowMs();
    recordLoginLocked(fresh->id, username, req.ip, true);
    User freshCopy = *fresh;
    res = sessionStateResponseLocked(freshCopy, body, 200);
  }
  audit("login", req.ip, username);
  return res;
}

// Route helpers.
static std::vector<std::string> pathParts(const std::string& route) {
  std::vector<std::string> parts;
  size_t pos = 0;
  while (pos < route.size()) {
    size_t slash = route.find('/', pos);
    std::string part = route.substr(
        pos, slash == std::string::npos ? std::string::npos : slash - pos);
    if (!part.empty()) parts.push_back(part);
    if (slash == std::string::npos) break;
    pos = slash + 1;
  }
  return parts;
}
static bool bodyFieldIs(const Json& body, const std::string& key, Json::Type type) {
  const Json* v = body.find(key);
  return !v || v->type == type;
}
// ---- OIDC single sign on ----
// Authorization code flow with PKCE. Admin config lives in an internal
// oidc_config extra; the client secret is encrypted with the data key
// inside that record, which is itself encrypted at rest. Plain http
// issuers are refused unless HACKO_OIDC_ALLOW_HTTP=1, which exists for
// local test providers. There is no SAML.
static bool oidcAllowHttp() {
  const char* v = std::getenv("HACKO_OIDC_ALLOW_HTTP");
  return v && std::string(v) == "1";
}
static bool oidcLoopbackHost(const std::string& host) {
  return host == "localhost" || host == "127.0.0.1" || host == "::1" ||
         host == "[::1]";
}
struct OidcConfig {
  bool enabled = true;
  // builtin: Hacko is its own provider, on by default with no config.
  // external: an outside provider set by an admin. off: no SSO button.
  std::string mode = "builtin";
  bool configured = false;
  std::string issuer, clientId, clientSecret, redirectUri, providerName;
  std::string scopes = "openid email profile offline_access";
  bool hasSecret = false;
};
// Caller holds g_dbMutex.
static OidcConfig loadOidcConfigLocked() {
  OidcConfig config;
  Extra* extra = findExtraByKindLocked("oidc_config");
  if (!extra) return config;
  Json data;
  if (!extraData(*extra, data)) return config;
  config.configured = true;
  config.mode = data.getStr("mode");
  config.enabled = data.getBool("enabled");
  config.issuer = data.getStr("issuer");
  config.clientId = data.getStr("clientId");
  config.redirectUri = data.getStr("redirectUri");
  config.providerName = data.getStr("providerName");
  {
    std::string scopes = data.getStr("scopes");
    if (scopes.empty()) {
      const Json* field = data.find("scopes");
      if (field && field->type == Json::Arr) {
        for (auto& item : field->arr)
          if (item.type == Json::Str) {
            if (!scopes.empty()) scopes += " ";
            scopes += item.str;
          }
      }
    }
    if (!scopes.empty()) config.scopes = scopes;
  }
  std::string enc = data.getStr("clientSecretEnc");
  config.hasSecret = !enc.empty();
  if (config.hasSecret) decryptField(enc, config.clientSecret);
  if (config.mode != "builtin" && config.mode != "external" &&
      config.mode != "off") {
    // Config saved before modes existed: an enabled outside provider
    // stays external, a disabled one stays off.
    config.mode = (config.enabled && !config.issuer.empty() &&
                   !config.clientId.empty()) ? "external" : "off";
  }
  if (config.mode == "builtin") config.enabled = true;
  if (config.mode == "off") config.enabled = false;
  return config;
}
static std::string normalizeIssuer(std::string issuer) {
  issuer = trim(issuer);
  while (issuer.size() > 8 && issuer.back() == '/') issuer.pop_back();
  return issuer;
}
// Returns "" when valid, else a plain error.
static std::string validateOidcIssuer(const std::string& rawIssuer) {
  std::string issuer = trim(rawIssuer);
  if (issuer.empty()) return "Issuer URL is required.";
  if (issuer.find('?') != std::string::npos ||
      issuer.find('#') != std::string::npos)
    return "Issuer URL is not valid.";
  hc::Url url;
  if (!hc::parseUrl(issuer, url)) return "Issuer URL is not valid.";
  if (url.scheme == "http" && !oidcAllowHttp() &&
      !oidcLoopbackHost(url.host))
    return "Issuer URL must use https.";
  if (url.scheme != "https" && url.scheme != "http")
    return "Issuer URL must use https.";
  return "";
}
static bool oidcEndpointOk(const std::string& endpoint) {
  hc::Url url;
  if (!hc::parseUrl(endpoint, url)) return false;
  if (url.scheme == "https") return true;
  return url.scheme == "http" &&
         (oidcAllowHttp() || oidcLoopbackHost(url.host));
}
static hc::Options oidcHttpOptions() {
  hc::Options opts;
  // The issuer is set by an admin, and company providers often live on
  // private networks, so private addresses are allowed here. Unfurl
  // keeps its private address block.
  opts.allowPrivate = true;
  const char* insecure = std::getenv("HACKO_OIDC_ALLOW_INSECURE_TLS");
  opts.verifyTls = !(insecure && std::string(insecure) == "1");
  opts.maxBodyBytes = 512 * 1024;
  opts.timeoutSec = 5;
  opts.maxRedirects = 2;
  return opts;
}
struct OidcDiscovery {
  std::string issuer, authorizationEndpoint, tokenEndpoint, jwksUri;
};
static std::mutex g_oidcCacheMutex;
static std::map<std::string, std::pair<long long, Json>> g_oidcDocCache;
// Fetches and checks a discovery or JWKS document, cached 10 minutes.
static bool fetchOidcJson(const std::string& url, bool forceFresh, Json& out,
                          std::string& error) {
  {
    std::lock_guard<std::mutex> lock(g_oidcCacheMutex);
    auto it = g_oidcDocCache.find(url);
    if (!forceFresh && it != g_oidcDocCache.end() &&
        nowMs() - it->second.first < 10 * 60 * 1000) {
      out = it->second.second;
      return true;
    }
  }
  hc::Result res = hc::request("GET", url,
                               {{"Accept", "application/json"}}, "",
                               oidcHttpOptions());
  if (!res.error.empty() || res.status != 200) {
    error = "Could not reach the sign in provider.";
    return false;
  }
  JsonParser parser(res.body);
  if (!parser.parse(out) || out.type != Json::Obj) {
    error = "The sign in provider sent a bad reply.";
    return false;
  }
  std::lock_guard<std::mutex> lock(g_oidcCacheMutex);
  g_oidcDocCache[url] = {nowMs(), out};
  return true;
}
static bool oidcDiscover(const OidcConfig& config, OidcDiscovery& discovery,
                         std::string& error) {
  std::string issuer = normalizeIssuer(config.issuer);
  std::string url = issuer;
  const std::string suffix = "/.well-known/openid-configuration";
  if (url.size() < suffix.size() ||
      url.compare(url.size() - suffix.size(), suffix.size(), suffix) != 0)
    url += suffix;
  Json doc;
  if (!fetchOidcJson(url, false, doc, error)) return false;
  discovery.issuer = normalizeIssuer(doc.getStr("issuer"));
  discovery.authorizationEndpoint = doc.getStr("authorization_endpoint");
  discovery.tokenEndpoint = doc.getStr("token_endpoint");
  discovery.jwksUri = doc.getStr("jwks_uri");
  if (discovery.issuer != issuer) {
    error = "The sign in provider issuer does not match the config.";
    return false;
  }
  if (!oidcEndpointOk(discovery.authorizationEndpoint) ||
      !oidcEndpointOk(discovery.tokenEndpoint) ||
      !oidcEndpointOk(discovery.jwksUri)) {
    error = "The sign in provider sent bad endpoints.";
    return false;
  }
  const Json* algs = doc.find("id_token_signing_alg_values_supported");
  if (algs && algs->type == Json::Arr && !algs->arr.empty()) {
    bool rs256 = false;
    for (auto& alg : algs->arr)
      if (alg.type == Json::Str && alg.str == "RS256") rs256 = true;
    if (!rs256) {
      error = "The sign in provider does not support RS256.";
      return false;
    }
  }
  return true;
}
static std::string oidcRedirectUri(const Request& req,
                                   const OidcConfig& config) {
  if (!config.redirectUri.empty()) return config.redirectUri;
  // The callback must be on the origin the browser actually used, so
  // the state cookie set at start is sent back. That origin is not
  // always HACKO_PUBLIC_URL: a tunnel URL changes between runs.
  return requestOrigin(req) + "/api/auth/oidc/callback";
}
static std::string oidcCookie(const std::string& name,
                              const std::string& value, long long maxAge) {
  std::string cookie = name + "=" + value +
      "; Path=/api/auth/oidc; SameSite=Lax; HttpOnly; Max-Age=" +
      std::to_string(maxAge);
  if (g_cookieSecure || g_requestSecure) cookie += "; Secure";
  return cookie;
}
static Response oidcFail(const Request& req, int status,
                         const std::string& message) {
  // Browser navigations land back on the login page with the plain
  // message the page shows. API callers and tests get plain JSON.
  if (req.header("accept").find("text/html") != std::string::npos) {
    Response res;
    res.status = 302;
    res.contentType = "text/plain; charset=utf-8";
    res.headers.push_back(
        {"Location", "/?oidc_error=" + urlEncode(message)});
    return res;
  }
  return errorResponse(status, message);
}
static std::string sanitizeSsoUsername(const std::string& raw) {
  std::string out;
  for (char c : toLower(trim(raw))) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.' || c == '-';
    out += ok ? c : '.';
  }
  while (!out.empty() && (out.front() == '.' || out.front() == '-'))
    out.erase(out.begin());
  while (!out.empty() && (out.back() == '.' || out.back() == '-'))
    out.pop_back();
  if (out.size() > 24) out = out.substr(0, 24);
  while (!out.empty() && (out.back() == '.' || out.back() == '-'))
    out.pop_back();
  return out;
}

static bool featErr(Response& out, int status,
                    const std::string& message);

// ---- Built-in OIDC provider (Hacko SSO) ----
// Hacko is its own identity provider by default. Signing keys, clients,
// codes and tokens live in internal extras, so their JSON is encrypted
// at rest in SQLite. Private key PEMs and client secrets get a second
// layer: the PEM is encryptField wrapped, secrets and codes and tokens
// are stored only as SHA-256 hashes.
static const char* OAUTH_BUILTIN_CLIENT = "hacko-web";
static const long long OAUTH_CODE_SECONDS = 300;
static const long long OAUTH_ACCESS_SECONDS = 3600;
static const long long OAUTH_ID_SECONDS = 600;
static const long long OAUTH_REFRESH_SECONDS = 30LL * 24 * 3600;

static std::string htmlEscape(const std::string& s) {
  std::string out;
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&#39;"; break;
      default: out += c;
    }
  }
  return out;
}
static std::string oauthIssuer(const Request& req) {
  std::string configured = publicOrigin();
  return configured.empty() ? requestOrigin(req) : configured;
}
static std::vector<std::string> oauthSplitScopes(const std::string& raw) {
  std::vector<std::string> out;
  std::string current;
  for (char c : raw) {
    if (c == ' ' || c == ',' || c == '\t') {
      if (!current.empty() && !containsId(out, current)) out.push_back(current);
      current.clear();
    } else current += c;
  }
  if (!current.empty() && !containsId(out, current)) out.push_back(current);
  return out;
}
static std::string oauthJoinScopes(const std::vector<std::string>& scopes) {
  std::string out;
  for (size_t i = 0; i < scopes.size(); i++) {
    if (i) out += ' ';
    out += scopes[i];
  }
  return out;
}
static bool oauthScopeSupported(const std::string& scope) {
  return scope == "openid" || scope == "profile" || scope == "email" ||
         scope == "offline_access" || scope == "groups";
}
static Json oauthStrArray(const std::vector<std::string>& values) {
  Json out = Json::array();
  for (auto& value : values) out.arr.push_back(Json::string(value));
  return out;
}
static std::vector<std::string> oauthJsonStrings(const Json& data,
                                                 const std::string& key) {
  std::vector<std::string> out;
  const Json* value = data.find(key);
  if (value && value->type == Json::Arr) {
    for (auto& item : value->arr)
      if (item.type == Json::Str && !item.str.empty() &&
          !containsId(out, item.str))
        out.push_back(item.str);
  } else if (value && value->type == Json::Str) {
    out = oauthSplitScopes(value->str);
  }
  return out;
}
static Extra* oauthFindExtraLocked(const std::string& kind,
                                   const std::string& targetId) {
  for (auto& extra : g_db.extras)
    if (extra.kind == kind && extra.targetId == targetId) return &extra;
  return nullptr;
}
static void oauthPutExtraLocked(const std::string& kind,
                                const std::string& ownerId,
                                const std::string& targetId,
                                const Json& data) {
  Extra* extra = oauthFindExtraLocked(kind, targetId);
  if (!extra) {
    Extra fresh;
    fresh.id = makeId("x");
    fresh.kind = kind;
    fresh.ownerId = ownerId;
    fresh.targetId = targetId;
    fresh.created = fresh.updated = nowMs();
    fresh.dataJson = jsonStringify(data);
    g_db.extras.push_back(fresh);
    return;
  }
  extra->ownerId = ownerId;
  extra->dataJson = jsonStringify(data);
  extra->updated = nowMs();
}
static bool oauthExtraDataLocked(const std::string& kind,
                                 const std::string& targetId, Json& data,
                                 std::string* ownerId = nullptr) {
  Extra* extra = oauthFindExtraLocked(kind, targetId);
  if (!extra) return false;
  if (ownerId) *ownerId = extra->ownerId;
  return extraData(*extra, data);
}
static void oauthCleanupLocked() {
  long long now = nowSec();
  g_db.extras.erase(std::remove_if(
      g_db.extras.begin(), g_db.extras.end(),
      [&](const Extra& extra) {
        if (extra.kind != "oauth_code" && extra.kind != "oauth_access" &&
            extra.kind != "oauth_refresh")
          return false;
        Json data;
        if (!extraData(extra, data)) return true;
        return data.getInt("expires") <= now;
      }), g_db.extras.end());
}

struct OAuthClient {
  std::string id, name, secretHash;
  std::vector<std::string> redirectUris;
  std::vector<std::string> scopes;
  bool builtin = false;
  bool isPublic = false;
  bool disabled = false;
  long long created = 0, updated = 0;
};
static OAuthClient oauthBuiltinClient() {
  OAuthClient client;
  client.id = OAUTH_BUILTIN_CLIENT;
  client.name = "Hacko";
  client.scopes = {"openid", "profile", "email", "offline_access",
                     "groups"};
  client.builtin = true;
  client.isPublic = true;
  return client;
}
static bool oauthClientFromData(const Json& data, OAuthClient& client) {
  client.id = data.getStr("clientId");
  client.name = data.getStr("name");
  client.secretHash = data.getStr("secretHash");
  client.redirectUris = oauthJsonStrings(data, "redirectUris");
  client.scopes = oauthJsonStrings(data, "scopes");
  client.builtin = data.getBool("builtin");
  client.isPublic = data.getBool("public") || client.secretHash.empty();
  client.disabled = data.getBool("disabled");
  client.created = data.getInt("created");
  client.updated = data.getInt("updated");
  if (client.scopes.empty())
    client.scopes = {"openid", "profile", "email", "offline_access",
                     "groups"};
  return !client.id.empty();
}
static Json oauthClientData(const OAuthClient& client) {
  Json data = Json::object();
  data.set("clientId", Json::string(client.id));
  data.set("name", Json::string(client.name));
  data.set("secretHash", Json::string(client.secretHash));
  data.set("redirectUris", oauthStrArray(client.redirectUris));
  data.set("scopes", oauthStrArray(client.scopes));
  data.set("builtin", Json::boolean(client.builtin));
  data.set("public", Json::boolean(client.isPublic));
  data.set("disabled", Json::boolean(client.disabled));
  data.set("created", Json::number(static_cast<double>(client.created)));
  data.set("updated", Json::number(static_cast<double>(client.updated)));
  return data;
}
static Json oauthClientJson(const OAuthClient& client,
                            const std::string& issuer) {
  Json out = Json::object();
  out.set("id", Json::string(client.id));
  out.set("clientId", Json::string(client.id));
  out.set("name", Json::string(client.name));
  std::vector<std::string> redirects = client.redirectUris;
  if (client.builtin)
    redirects = {issuer + "/api/auth/oidc/callback"};
  out.set("redirectUris", oauthStrArray(redirects));
  out.set("scopes", oauthStrArray(client.scopes));
  out.set("builtin", Json::boolean(client.builtin));
  out.set("public", Json::boolean(client.isPublic));
  out.set("confidential", Json::boolean(!client.isPublic));
  out.set("hasSecret", Json::boolean(!client.secretHash.empty()));
  out.set("disabled", Json::boolean(client.disabled));
  out.set("created", Json::number(static_cast<double>(client.created)));
  out.set("updated", Json::number(static_cast<double>(client.updated)));
  return out;
}
// Caller holds g_dbMutex.
static bool oauthLoadClientLocked(const std::string& clientId,
                                  OAuthClient& client) {
  if (clientId == OAUTH_BUILTIN_CLIENT) {
    client = oauthBuiltinClient();
    Json data;
    OAuthClient stored;
    if (oauthExtraDataLocked("oauth_client", clientId, data) &&
        oauthClientFromData(data, stored)) {
      client.created = stored.created;
      client.updated = stored.updated;
      client.disabled = stored.disabled;
    }
    return true;
  }
  Json data;
  if (!oauthExtraDataLocked("oauth_client", clientId, data)) return false;
  return oauthClientFromData(data, client);
}
static std::vector<OAuthClient> oauthListClientsLocked() {
  std::vector<OAuthClient> out;
  OAuthClient builtin;
  oauthLoadClientLocked(OAUTH_BUILTIN_CLIENT, builtin);
  out.push_back(builtin);
  for (auto& extra : g_db.extras) {
    if (extra.kind != "oauth_client" ||
        extra.targetId == OAUTH_BUILTIN_CLIENT)
      continue;
    Json data;
    OAuthClient client;
    if (extraData(extra, data) && oauthClientFromData(data, client))
      out.push_back(client);
  }
  std::sort(out.begin() + 1, out.end(),
            [](const OAuthClient& a, const OAuthClient& b) {
              return a.created < b.created;
            });
  return out;
}

// Signing keys. Data form: {activeKid, keys:[{kid, privateKeyEnc,
// created}]}. Old keys stay in JWKS after a rotation.
static bool oauthLoadKeysLocked(std::vector<RsaSigningKey>& keys,
                                std::string& activeKid) {
  keys.clear();
  Json data;
  if (!oauthExtraDataLocked("oauth_signing_key", "main", data))
    return false;
  activeKid = data.getStr("activeKid");
  const Json* list = data.find("keys");
  if (!list || list->type != Json::Arr) return false;
  for (auto& item : list->arr) {
    if (item.type != Json::Obj) continue;
    std::string pem;
    if (!decryptField(item.getStr("privateKeyEnc"), pem)) continue;
    RsaSigningKey key;
    if (loadRsaSigningKey(pem, key)) keys.push_back(key);
  }
  return !keys.empty();
}
static bool oauthSaveKeysLocked(const std::vector<RsaSigningKey>& keys,
                                const std::string& activeKid) {
  Json list = Json::array();
  for (auto& key : keys) {
    Json item = Json::object();
    item.set("kid", Json::string(key.kid));
    item.set("privateKeyEnc",
             Json::string(encryptField(key.privateKeyPem)));
    item.set("created", Json::number(static_cast<double>(nowMs())));
    list.arr.push_back(item);
  }
  Json data = Json::object();
  data.set("activeKid", Json::string(activeKid));
  data.set("keys", list);
  oauthPutExtraLocked("oauth_signing_key", "u_hacko", "main", data);
  return saveDbLocked();
}
// Caller holds g_dbMutex. Creates the signing key and built-in client
// on first use, so a fresh install has SSO with zero config.
static bool oauthEnsureProviderLocked() {
  bool changed = false;
  std::vector<RsaSigningKey> keys;
  std::string activeKid;
  if (!oauthLoadKeysLocked(keys, activeKid)) {
    RsaSigningKey key;
    if (!generateRsaSigningKey(key)) return false;
    keys.push_back(key);
    activeKid = key.kid;
    if (!oauthSaveKeysLocked(keys, activeKid)) return false;
  }
  Json data;
  if (!oauthExtraDataLocked("oauth_client", OAUTH_BUILTIN_CLIENT, data)) {
    OAuthClient client = oauthBuiltinClient();
    client.created = client.updated = nowMs();
    oauthPutExtraLocked("oauth_client", "u_hacko", client.id,
                        oauthClientData(client));
    changed = true;
  }
  if (changed && !saveDbLocked()) return false;
  return true;
}
static bool oauthActiveKeyLocked(RsaSigningKey& active,
                                 std::vector<RsaSigningKey>* all = nullptr) {
  if (!oauthEnsureProviderLocked()) return false;
  std::vector<RsaSigningKey> keys;
  std::string activeKid;
  if (!oauthLoadKeysLocked(keys, activeKid)) return false;
  if (all) *all = keys;
  for (auto& key : keys)
    if (key.kid == activeKid) { active = key; return true; }
  active = keys.back();
  return true;
}
static Json oauthJwksLocked() {
  Json root = Json::object();
  Json list = Json::array();
  std::vector<RsaSigningKey> keys;
  std::string activeKid;
  if (oauthEnsureProviderLocked() &&
      oauthLoadKeysLocked(keys, activeKid)) {
    for (auto& key : keys) list.arr.push_back(rsaJwkJson(key));
  }
  root.set("keys", list);
  return root;
}

static Json oauthClaimsLocked(const User& user,
                              const std::vector<std::string>& scopes) {
  Json claims = Json::object();
  claims.set("sub", Json::string(user.id));
  auto groupsClaim = [&]() {
    Json groups = Json::array();
    std::vector<std::string> seen;
    for (auto& extra : g_db.extras) {
      if (extra.kind != "user_group") continue;
      Json data;
      if (!extraData(extra, data)) continue;
      std::vector<std::string> members;
      for (const char* key : {"members", "memberIds", "userIds"}) {
        const Json* field = data.find(key);
        if (field && field->type == Json::Arr)
          for (auto& item : field->arr)
            if (item.type == Json::Str) members.push_back(item.str);
      }
      if (!containsId(members, user.id)) continue;
      std::string name = data.getStr("handle");
      if (name.empty()) name = data.getStr("name");
      if (name.empty()) name = extra.id;
      if (!containsId(seen, name)) {
        seen.push_back(name);
        groups.arr.push_back(Json::string(name));
      }
    }
    return groups;
  };
  if (containsId(scopes, "profile")) {
    claims.set("preferred_username", Json::string(user.username));
    claims.set("name", Json::string(
        user.displayName.empty() ? user.username : user.displayName));
    claims.set("picture", Json());
    claims.set("role", Json::string(user.role.empty()
        ? (isAdminOrAbove(user) ? "admin" : "member") : user.role));
    claims.set("admin", Json::boolean(isAdminOrAbove(user)));
    claims.set("owner", Json::boolean(user.role == "owner"));
    claims.set("groups", groupsClaim());
  } else if (containsId(scopes, "groups")) {
    claims.set("groups", groupsClaim());
  }
  if (containsId(scopes, "email")) {
    claims.set("email", Json::string(user.email));
    // No email verification flow exists, so this is honestly false
    // in both backends until one does.
    claims.set("email_verified", Json::boolean(false));
  }
  return claims;
}
struct OAuthTokens {
  std::string accessToken, idToken, refreshToken;
  long long expiresIn = OAUTH_ACCESS_SECONDS;
};
// Caller holds g_dbMutex and saves after. familyId empty starts a new
// refresh family.
static bool oauthIssueTokensLocked(const std::string& issuer,
                                   const OAuthClient& client,
                                   const User& user,
                                   const std::vector<std::string>& scopes,
                                   const std::string& nonce,
                                   long long authTime,
                                   const std::string& familyId,
                                   OAuthTokens& out) {
  RsaSigningKey key;
  if (!oauthActiveKeyLocked(key)) return false;
  long long now = nowSec();
  std::string family = familyId.empty() ? randomHex(16) : familyId;
  std::string jti = randomHex(16);
  Json accessClaims = oauthClaimsLocked(user, scopes);
  accessClaims.set("iss", Json::string(issuer));
  accessClaims.set("aud", Json::string(issuer + "/oauth/userinfo"));
  accessClaims.set("client_id", Json::string(client.id));
  accessClaims.set("scope", Json::string(oauthJoinScopes(scopes)));
  accessClaims.set("iat", Json::number(static_cast<double>(now)));
  accessClaims.set("exp",
      Json::number(static_cast<double>(now + OAUTH_ACCESS_SECONDS)));
  accessClaims.set("jti", Json::string(jti));
  accessClaims.set("token_use", Json::string("access"));
  if (!signRs256Jwt(key, accessClaims, out.accessToken)) return false;

  Json idClaims = oauthClaimsLocked(user, scopes);
  idClaims.set("iss", Json::string(issuer));
  idClaims.set("aud", Json::string(client.id));
  idClaims.set("iat", Json::number(static_cast<double>(now)));
  idClaims.set("exp",
      Json::number(static_cast<double>(now + OAUTH_ID_SECONDS)));
  idClaims.set("auth_time", Json::number(static_cast<double>(
      authTime > 0 ? authTime : now)));
  if (!nonce.empty()) idClaims.set("nonce", Json::string(nonce));
  // at_hash binds the id token to the access token.
  std::string atHash = sha256(out.accessToken).substr(0, 16);
  idClaims.set("at_hash", Json::string(b64UrlEncode(atHash)));
  if (!signRs256Jwt(key, idClaims, out.idToken)) return false;

  // Refresh tokens are only issued for offline_access grants.
  bool wantRefresh = containsId(scopes, "offline_access");
  if (wantRefresh)
    out.refreshToken = "hacko_rt_" + b64UrlEncode(randomBytes(32));
  Json accessData = Json::object();
  accessData.set("tokenHash",
      Json::string(toHex(sha256(out.accessToken))));
  accessData.set("jti", Json::string(jti));
  accessData.set("clientId", Json::string(client.id));
  accessData.set("userId", Json::string(user.id));
  accessData.set("scope", Json::string(oauthJoinScopes(scopes)));
  accessData.set("issuer", Json::string(issuer));
  accessData.set("familyId", Json::string(family));
  accessData.set("expires",
      Json::number(static_cast<double>(now + OAUTH_ACCESS_SECONDS)));
  accessData.set("revoked", Json::boolean(false));
  accessData.set("created", Json::number(static_cast<double>(nowMs())));
  oauthPutExtraLocked("oauth_access", user.id,
                      toHex(sha256(out.accessToken)), accessData);

  if (!wantRefresh) {
    out.expiresIn = OAUTH_ACCESS_SECONDS;
    return true;
  }
  Json refreshData = Json::object();
  refreshData.set("tokenHash",
      Json::string(toHex(sha256(out.refreshToken))));
  refreshData.set("clientId", Json::string(client.id));
  refreshData.set("userId", Json::string(user.id));
  refreshData.set("scope", Json::string(oauthJoinScopes(scopes)));
  refreshData.set("issuer", Json::string(issuer));
  refreshData.set("familyId", Json::string(family));
  refreshData.set("authTime", Json::number(static_cast<double>(
      authTime > 0 ? authTime : now)));
  refreshData.set("expires",
      Json::number(static_cast<double>(now + OAUTH_REFRESH_SECONDS)));
  refreshData.set("used", Json::boolean(false));
  refreshData.set("revoked", Json::boolean(false));
  refreshData.set("created", Json::number(static_cast<double>(nowMs())));
  oauthPutExtraLocked("oauth_refresh", user.id,
                      toHex(sha256(out.refreshToken)), refreshData);
  out.expiresIn = OAUTH_ACCESS_SECONDS;
  return true;
}
static Json oauthTokenJson(const OAuthTokens& tokens,
                           const std::vector<std::string>& scopes) {
  Json root = Json::object();
  root.set("access_token", Json::string(tokens.accessToken));
  root.set("token_type", Json::string("Bearer"));
  root.set("expires_in", Json::number(static_cast<double>(tokens.expiresIn)));
  if (!tokens.refreshToken.empty())
    root.set("refresh_token", Json::string(tokens.refreshToken));
  root.set("id_token", Json::string(tokens.idToken));
  root.set("scope", Json::string(oauthJoinScopes(scopes)));
  return root;
}
static Response oauthError(int status, const std::string& error,
                           const std::string& description) {
  Json root = Json::object();
  root.set("error", Json::string(error));
  root.set("error_description", Json::string(description));
  Response res = jsonResponse(status, root);
  res.headers.push_back({"Cache-Control", "no-store"});
  res.headers.push_back({"Pragma", "no-cache"});
  if (status == 401)
    res.headers.push_back(
        {"WWW-Authenticate", "Bearer realm=\"Hacko SSO\""});
  return res;
}
static std::map<std::string, std::string> oauthForm(const Request& req) {
  std::string type = toLower(req.header("content-type"));
  if (type.rfind("application/x-www-form-urlencoded", 0) == 0)
    return parseQuery(req.body);
  Json body;
  std::map<std::string, std::string> out;
  if (parseJsonBody(req, body)) {
    for (auto& kv : body.obj) {
      if (kv.second.type == Json::Str) out[kv.first] = kv.second.str;
      else if (kv.second.type == Json::Bool)
        out[kv.first] = kv.second.b ? "true" : "false";
      else if (kv.second.type == Json::Num)
        out[kv.first] = std::to_string(
            static_cast<long long>(kv.second.num));
    }
  }
  return out;
}
static std::string oauthFormValue(
    const std::map<std::string, std::string>& form,
    const std::string& key) {
  auto it = form.find(key);
  return it == form.end() ? "" : it->second;
}
// Client authentication for token, revoke and introspect. Public
// clients send client_id and rely on PKCE. Confidential clients must
// prove the secret, by Basic auth or client_secret in the form.
static bool oauthAuthenticateClientLocked(
    const Request& req,
    const std::map<std::string, std::string>& form,
    OAuthClient& client, std::string& error) {
  std::string clientId = oauthFormValue(form, "client_id");
  std::string secret = oauthFormValue(form, "client_secret");
  std::string authz = req.header("authorization");
  if (authz.rfind("Basic ", 0) == 0) {
    std::string decoded;
    // Basic uses standard base64. Reuse the field decoder with padding.
    std::string encoded = trim(authz.substr(6));
    while (encoded.size() % 4) encoded += '=';
    if (b64DecodeRaw(encoded, decoded)) {
      size_t colon = decoded.find(':');
      if (colon != std::string::npos) {
        std::string basicId, basicSecret;
        urlDecode(decoded.substr(0, colon), basicId, false);
        urlDecode(decoded.substr(colon + 1), basicSecret, false);
        if (!clientId.empty() && clientId != basicId) {
          error = "Client authentication failed.";
          return false;
        }
        clientId = basicId;
        secret = basicSecret;
      }
    }
  }
  if (clientId.empty() || clientId.size() > 200 ||
      !oauthLoadClientLocked(clientId, client) || client.disabled) {
    error = "Client authentication failed.";
    return false;
  }
  if (!client.isPublic) {
    std::string hash = toHex(sha256(secret));
    if (secret.empty() || client.secretHash.empty() ||
        !constantTimeEqual(hash, client.secretHash)) {
      error = "Client authentication failed.";
      return false;
    }
  }
  return true;
}
static void oauthRevokeFamilyLocked(const std::string& familyId) {
  if (familyId.empty()) return;
  for (auto& extra : g_db.extras) {
    if (extra.kind != "oauth_refresh" && extra.kind != "oauth_access")
      continue;
    Json data;
    if (!extraData(extra, data)) continue;
    if (data.getStr("familyId") != familyId) continue;
    data.set("revoked", Json::boolean(true));
    extra.dataJson = jsonStringify(data);
    extra.updated = nowMs();
  }
}

struct OAuthAuthorizeParams {
  std::string clientId, redirectUri, responseType, scopeRaw, state, nonce;
  std::string challenge, challengeMethod, prompt, loginHint;
  std::vector<std::string> scopes;
};
static OAuthAuthorizeParams oauthParamsFrom(
    const std::map<std::string, std::string>& values) {
  OAuthAuthorizeParams params;
  auto get = [&](const char* key) {
    auto it = values.find(key);
    return it == values.end() ? std::string() : it->second;
  };
  params.clientId = get("client_id");
  params.redirectUri = get("redirect_uri");
  params.responseType = get("response_type");
  params.scopeRaw = get("scope");
  params.state = get("state");
  params.nonce = get("nonce");
  params.challenge = get("code_challenge");
  params.challengeMethod = get("code_challenge_method");
  params.prompt = get("prompt");
  params.loginHint = get("login_hint");
  params.scopes = oauthSplitScopes(params.scopeRaw);
  return params;
}
static bool oauthRedirectAllowed(const OAuthClient& client,
                                 const std::string& issuer,
                                 const std::string& redirectUri,
                                 const std::string& origin = "") {
  if (client.builtin)
    return redirectUri == issuer + "/api/auth/oidc/callback" ||
           (!origin.empty() &&
            redirectUri == origin + "/api/auth/oidc/callback");
  return containsId(client.redirectUris, redirectUri);
}
// Returns "" when valid. redirectSafe says errors may go back to the
// client redirect URI. Caller holds g_dbMutex.
static std::string oauthValidateAuthorizeLocked(
    const OAuthAuthorizeParams& params, const std::string& issuer,
    const std::string& origin, OAuthClient& client, bool& redirectSafe,
    std::string& errorCode) {
  redirectSafe = false;
  errorCode = "invalid_request";
  if (params.clientId.empty() || params.clientId.size() > 200 ||
      !oauthLoadClientLocked(params.clientId, client)) {
    errorCode = "invalid_client";
    return "Unknown client.";
  }
  if (client.disabled) {
    errorCode = "invalid_client";
    return "That client is disabled.";
  }
  if (params.redirectUri.empty() ||
      !oauthRedirectAllowed(client, issuer, params.redirectUri, origin)) {
    return "Redirect URI does not match this client.";
  }
  redirectSafe = true;
  if (params.responseType != "code") {
    errorCode = "unsupported_response_type";
    return "Only response_type=code is supported.";
  }
  if (params.scopes.empty() || !containsId(params.scopes, "openid")) {
    errorCode = "invalid_scope";
    return "Scope must include openid.";
  }
  for (auto& scope : params.scopes) {
    if (!oauthScopeSupported(scope) ||
        !containsId(client.scopes, scope)) {
      errorCode = "invalid_scope";
      return "Scope is not allowed for this client.";
    }
  }
  if (params.challengeMethod != "S256" ||
      params.challenge.size() < 43 || params.challenge.size() > 128) {
    return "PKCE with S256 is required.";
  }
  for (char c : params.challenge) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) return "Code challenge is not valid.";
  }
  if (params.state.size() > 512 || params.nonce.size() > 512 ||
      hasControl(params.state, false) ||
      hasControl(params.nonce, false))
    return "State or nonce is not valid.";
  if (!params.prompt.empty() && params.prompt != "login" &&
      params.prompt != "consent" && params.prompt != "none" &&
      params.prompt != "select_account")
    return "Prompt is not valid.";
  return "";
}
static std::string oauthRedirectWith(
    const std::string& redirectUri,
    const std::vector<std::pair<std::string, std::string>>& fields) {
  std::string out = redirectUri;
  out += out.find('?') == std::string::npos ? "?" : "&";
  out += formEncode(fields);
  return out;
}
static Response oauthRedirectResponse(const std::string& location) {
  Response res;
  res.status = 302;
  res.contentType = "text/plain; charset=utf-8";
  res.headers.push_back({"Location", location});
  res.headers.push_back({"Cache-Control", "no-store"});
  return res;
}
static std::string oauthHiddenFields(const OAuthAuthorizeParams& params) {
  auto field = [](const char* name, const std::string& value) {
    return "<input type=\"hidden\" name=\"" + std::string(name) +
           "\" value=\"" + htmlEscape(value) + "\">";
  };
  return field("client_id", params.clientId) +
         field("redirect_uri", params.redirectUri) +
         field("response_type", params.responseType) +
         field("scope", params.scopeRaw) +
         field("state", params.state) +
         field("nonce", params.nonce) +
         field("code_challenge", params.challenge) +
         field("code_challenge_method", params.challengeMethod) +
         field("prompt", params.prompt);
}
static std::string oauthPageCsp(const OAuthAuthorizeParams& params) {
  std::string formAction = "'self'";
  hc::Url url;
  if (hc::parseUrl(params.redirectUri, url))
    formAction += " " + url.scheme + "://" + url.authority();
  return "default-src 'none'; style-src 'unsafe-inline'; "
         "form-action " + formAction + "; base-uri 'none'; "
         "frame-ancestors 'none'";
}
// Saved account theme wins on the consent page; the login page has
// no account yet, so it uses the hacko_theme cookie the app sets
// when a theme is picked. With neither, the page keeps the OS
// light/dark choice in the CSS below.
static std::string oauthPageTheme(const Request& req,
                                  const std::string& userId) {
  if (!userId.empty()) {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    std::string saved = themeForLocked(userId);
    if (!saved.empty()) return saved;
  }
  std::string cookie = req.cookie("hacko_theme");
  return validTheme(cookie) ? cookie : "";
}
static Response oauthHtmlPage(int status, const std::string& title,
                              const std::string& body,
                              const std::string& csp,
                              const std::string& theme = "") {
  Response res;
  res.status = status;
  res.contentType = "text/html; charset=utf-8";
  res.cspOverride = csp;
  res.cacheOverride = "no-store";
  const char* const* colors =
      validTheme(theme) ? themePageColors(theme) : nullptr;
  std::string themeCss;
  if (colors) {
    themeCss = std::string("body{background:") + colors[1] +
               ";color:" + colors[2] + "}main{background:" + colors[0] +
               ";border-color:" + colors[4] + "}p{color:" + colors[3] +
               "}input{background:" + colors[0] + ";color:" + colors[2] +
               ";border-color:" + colors[4] + "}.primary{background:" +
               colors[5] + ";color:" + colors[6] + ";border-color:" +
               colors[5] + "}.secondary{background:" + colors[0] +
               ";color:" + colors[2] + ";border-color:" + colors[4] +
               "}.scopes{background:" + colors[1] + ";border-color:" +
               colors[4] + "}";
  }
  res.body =
      "<!DOCTYPE html><html lang=\"en\"" +
      (colors ? " data-theme=\"" + theme + "\"" : std::string()) +
      "><head><meta charset=\"utf-8\">"
      "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      "<title>" + htmlEscape(title) + " - Hacko SSO</title><style>"
      "*{box-sizing:border-box}body{margin:0;font-family:Arial,Helvetica,"
      "sans-serif;background:#f4f4f5;color:#18181b;display:flex;"
      "min-height:100vh;align-items:center;justify-content:center;padding:20px}"
      "main{background:#fff;border:1px solid #d4d4d8;border-radius:8px;"
      "max-width:420px;width:100%;padding:28px}h1{font-size:24px;margin:0 0 8px}"
      "p{color:#52525b;line-height:1.45}a{color:inherit}"
      "label{display:block;font-weight:bold;"
      "margin:14px 0 6px}input{width:100%;padding:10px;border:1px solid #a1a1aa;"
      "border-radius:6px;font-size:16px}.row{display:flex;gap:10px;margin-top:20px}"
      "button{flex:1;padding:11px;border-radius:6px;font-size:15px;font-weight:bold;"
      "cursor:pointer}.primary{background:#111;color:#fff;border:1px solid #111}"
      ".secondary{background:#fff;color:#111;border:1px solid #a1a1aa}"
      ".error{color:#b91c1c}.scopes{background:#f4f4f5;border:1px solid #e4e4e7;"
      "border-radius:6px;padding:10px 14px}.small{font-size:13px;color:#71717a}"
      "@media(prefers-color-scheme:dark){body{background:#161618;color:#f4f4f5}"
      "main{background:#1f1f22;border-color:#3f3f46}p{color:#d4d4d8}"
      "input{background:#161618;color:#f4f4f5;border-color:#52525b}"
      ".primary{background:#fff;color:#111;border-color:#fff}"
      ".secondary{background:#1f1f22;color:#f4f4f5;border-color:#52525b}"
      ".scopes{background:#161618;border-color:#3f3f46}}" +
      themeCss +
      "</style></head><body><main>" + body + "</main></body></html>";
  return res;
}
static Response oauthErrorPage(int status, const std::string& title,
                               const std::string& message,
                               const OAuthAuthorizeParams& params) {
  return oauthHtmlPage(
      status, title,
      "<h1>" + htmlEscape(title) + "</h1><p class=\"error\">" +
          htmlEscape(message) +
          "</p><p><a href=\"/\">Back to log in</a></p>",
      oauthPageCsp(params));
}
static std::string oauthScopeText(const std::vector<std::string>& scopes) {
  std::string out;
  for (auto& scope : scopes) {
    std::string text = scope;
    if (scope == "openid") text = "Sign you in";
    else if (scope == "profile") text = "Your name and username";
    else if (scope == "email") text = "Your email address";
    else if (scope == "offline_access") text = "Stay signed in";
    else if (scope == "groups") text = "Your groups and role";
    out += "<li>" + htmlEscape(text) + "</li>";
  }
  return out;
}
static std::string oauthCsrfToken(const Request& req, Response* res) {
  std::string token = req.cookie("hacko_csrf");
  if (isHexToken(token)) return token;
  token = randomHex(32);
  if (res) {
    res->headers.push_back(
        {"Set-Cookie", "hacko_csrf=" + token +
             cookieFlags(false, SESSION_SECONDS)});
  }
  return token;
}
static bool oauthCheckFormCsrf(const Request& req,
                               const std::map<std::string, std::string>& form,
                               const AuthContext* auth) {
  if (!checkOrigin(req)) return false;
  std::string cookie = req.cookie("hacko_csrf");
  std::string given = oauthFormValue(form, "csrf");
  if (!isHexToken(cookie) || !isHexToken(given) ||
      !constantTimeEqual(cookie, given))
    return false;
  if (auth && auth->ok) {
    std::string hash = toHex(sha256(given));
    if (!constantTimeEqual(hash, auth->session.csrfHash)) return false;
  }
  return true;
}
static Response oauthLoginPage(const Request& req,
                               const OAuthAuthorizeParams& params,
                               const OAuthClient& client,
                               const std::string& error, int status) {
  Response res;
  std::string csrf = oauthCsrfToken(req, &res);
  std::string body =
      "<h1>Sign in to Hacko</h1><p>" + htmlEscape(client.name) +
      " wants to sign you in with Hacko SSO.</p>";
  if (!error.empty())
    body += "<p class=\"error\">" + htmlEscape(error) + "</p>";
  body +=
      "<form method=\"post\" action=\"/oauth/authorize\">" +
      oauthHiddenFields(params) +
      "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">"
      "<input type=\"hidden\" name=\"action\" value=\"login\">"
      "<label>Username<input name=\"username\" autocomplete=\"username\" "
      "autocapitalize=\"none\" required value=\"" +
      htmlEscape(params.loginHint) + "\"></label>"
      "<label>Password<input name=\"password\" type=\"password\" "
      "autocomplete=\"current-password\" required></label>"
      "<label>2FA code if you use one<input name=\"totp\" "
      "inputmode=\"numeric\" autocomplete=\"one-time-code\"></label>"
      "<div class=\"row\"><button class=\"primary\" type=\"submit\">"
      "Sign in</button></div></form>"
      "<p class=\"small\">No account yet? Create one here.</p>"
      "<form method=\"post\" action=\"/oauth/authorize\">" +
      oauthHiddenFields(params) +
      "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">"
      "<input type=\"hidden\" name=\"action\" value=\"signup\">"
      "<label>Username<input name=\"username\" autocomplete=\"username\" "
      "autocapitalize=\"none\" required></label>"
      "<label>Display name<input name=\"displayName\" autocomplete=\"name\">"
      "</label>"
      "<label>Email<input name=\"email\" type=\"email\" autocomplete=\"email\">"
      "</label>"
      "<label>Password<input name=\"password\" type=\"password\" "
      "autocomplete=\"new-password\" minlength=\"8\" required></label>"
      "<div class=\"row\"><button class=\"secondary\" type=\"submit\">"
      "Create account</button></div></form>"
      "<p><a href=\"/\">Back to log in</a></p>";
  Response page = oauthHtmlPage(status, "Sign in", body,
                                oauthPageCsp(params),
                                oauthPageTheme(req, ""));
  page.headers.insert(page.headers.end(), res.headers.begin(),
                      res.headers.end());
  return page;
}
static Response oauthConsentPage(const Request& req,
                                 const OAuthAuthorizeParams& params,
                                 const OAuthClient& client,
                                 const User& user) {
  Response res;
  std::string csrf = oauthCsrfToken(req, &res);
  std::string body =
      "<h1>Allow " + htmlEscape(client.name) + "?</h1>"
      "<p>Signed in as <strong>" + htmlEscape(user.username) +
      "</strong>. This app is asking for:</p>"
      "<ul class=\"scopes\">" + oauthScopeText(params.scopes) + "</ul>"
      "<form method=\"post\" action=\"/oauth/authorize\">" +
      oauthHiddenFields(params) +
      "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">"
      "<div class=\"row\">"
      "<button class=\"secondary\" type=\"submit\" name=\"action\" "
      "value=\"deny\">Deny</button>"
      "<button class=\"primary\" type=\"submit\" name=\"action\" "
      "value=\"consent\">Allow</button>"
      "</div></form>";
  Response page = oauthHtmlPage(200, "Allow access", body,
                                oauthPageCsp(params),
                                oauthPageTheme(req, user.id));
  page.headers.insert(page.headers.end(), res.headers.begin(),
                      res.headers.end());
  return page;
}
// Issues a code and redirects to the client. Caller does not hold lock.
static Response oauthIssueCodeRedirect(const Request& req,
                                       const OAuthAuthorizeParams& params,
                                       const OAuthClient& client,
                                       const User& user,
                                       long long authTime) {
  std::string code = "hacko_code_" + b64UrlEncode(randomBytes(32));
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    oauthCleanupLocked();
    Json data = Json::object();
    data.set("codeHash", Json::string(toHex(sha256(code))));
    data.set("clientId", Json::string(client.id));
    data.set("userId", Json::string(user.id));
    data.set("issuer", Json::string(oauthIssuer(req)));
    data.set("redirectUri", Json::string(params.redirectUri));
    data.set("scope", Json::string(oauthJoinScopes(params.scopes)));
    data.set("nonce", Json::string(params.nonce));
    data.set("challenge", Json::string(params.challenge));
    data.set("authTime", Json::number(static_cast<double>(
        authTime > 0 ? authTime : nowSec())));
    data.set("expires", Json::number(static_cast<double>(
        nowSec() + OAUTH_CODE_SECONDS)));
    data.set("used", Json::boolean(false));
    data.set("created", Json::number(static_cast<double>(nowMs())));
    oauthPutExtraLocked("oauth_code", user.id, toHex(sha256(code)), data);
    if (!saveDbLocked())
      return oauthError(500, "server_error", "Could not save the code.");
  }
  std::vector<std::pair<std::string, std::string>> fields = {
      {"code", code}};
  if (!params.state.empty()) fields.push_back({"state", params.state});
  audit("oauth_code_issued", clientIp(req), user.username);
  return oauthRedirectResponse(
      oauthRedirectWith(params.redirectUri, fields));
}

// Password sign in and sign up for the provider login page. On success
// user and sessionHeaders are set and error is empty.
static bool oauthFormAuthenticate(
    const Request& req,
    const std::map<std::string, std::string>& form, User& user,
    std::vector<std::pair<std::string, std::string>>& sessionHeaders,
    std::string& error, int& status) {
  std::string action = oauthFormValue(form, "action");
  std::string username = toLower(trim(oauthFormValue(form, "username")));
  std::string password = oauthFormValue(form, "password");
  status = 401;
  if (action == "signup") {
    if (!rateAllow("signup-ip:" + clientIp(req), 10, 3600) ||
        !rateAllow("auth-ip:" + clientIp(req), 30, 600)) {
      error = "Too many attempts. Try again later.";
      status = 429;
      return false;
    }
    std::string displayName = trim(oauthFormValue(form, "displayName"));
    std::string email = trim(oauthFormValue(form, "email"));
    if (displayName.empty()) displayName = username;
    if (!validUsername(username)) {
      error = "Username must be 2 to 24 characters.";
      status = 400;
      return false;
    }
    if (!validPassword(password)) {
      error = "Password must be at least 8 characters.";
      status = 400;
      return false;
    }
    if (!validDisplayName(displayName) || !validEmail(email)) {
      error = "Name or email is not valid.";
      status = 400;
      return false;
    }
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!userIdByUsernameIndexLocked(username).empty()) {
        error = "That username is taken.";
        status = 409;
        return false;
      }
    }
    std::string salt = randomBytes(16);
    User fresh;
    fresh.id = makeId("u");
    fresh.username = username;
    fresh.displayName = displayName;
    fresh.email = email;
    fresh.saltHex = toHex(salt);
    fresh.hashHex = toHex(pbkdf2Sha256(password, salt,
                                       PBKDF2_ITERATIONS, 32));
    fresh.iterations = PBKDF2_ITERATIONS;
    fresh.created = nowMs();
    fresh.lastSeen = nowMs();
    Json joined = Json::object();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!userIdByUsernameIndexLocked(username).empty()) {
        error = "That username is taken.";
        status = 409;
        return false;
      }
      if ((inviteOnlySignup() ||
           !trim(oauthFormValue(form, "inviteCode")).empty()) &&
          !signupInviteOkLocked(
              trim(oauthFormValue(form, "inviteCode")), fresh.id, true)) {
        error = inviteSignupError(
            trim(oauthFormValue(form, "inviteCode")));
        status = 403;
        return false;
      }
      bool anyReal = false;
      for (auto& candidate : g_db.users)
        if (!candidate.bot) anyReal = true;
      fresh.role = anyReal ? "member" : "owner";
      syncAdminFlag(fresh);
      g_db.users.push_back(fresh);
      ensureOrgsLocked();
      if (!g_db.workspaceWelcome.empty())
        botMessageLocked(dmRoomId("u_hacko", fresh.id),
                         g_db.workspaceWelcome);
      recordLoginLocked(fresh.id, username, clientIp(req), true);
      sessionHeaders = startSessionLocked(fresh);
      joined.set("user", publicUserLocked(fresh, onlineUsers()));
      user = fresh;
    }
    audit("oauth_signup", clientIp(req), username);
    broadcast("user_joined", joined, nullptr);
    return true;
  }
  if (!rateAllow("auth-ip:" + clientIp(req), 30, 600)) {
    error = "Too many attempts. Try again later.";
    status = 429;
    return false;
  }
  if (username.size() > 24 || password.size() > 128 ||
      accountLocked(username)) {
    error = accountLocked(username)
        ? "Too many attempts. Try again later."
        : "Wrong username or password.";
    status = accountLocked(username) ? 429 : 401;
    return false;
  }
  bool found = false;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    std::string userId = userIdByUsernameIndexLocked(username);
    const User* candidate = userId.empty()
        ? nullptr : findUserLocked(userId);
    if (candidate && !candidate->bot &&
        candidate->username == username) {
      user = *candidate;
      found = true;
    }
  }
  bool ok = false;
  if (found) {
    std::string salt, expected;
    fromHex(user.saltHex, salt);
    fromHex(user.hashHex, expected);
    ok = constantTimeEqual(
        pbkdf2Sha256(password, salt, user.iterations, 32), expected);
  } else {
    pbkdf2Sha256(password, std::string(16, '\x5a'),
                 PBKDF2_ITERATIONS, 32);
  }
  if (!ok) {
    accountFailure(username);
    std::lock_guard<std::mutex> lock(g_dbMutex);
    recordLoginLocked(found ? user.id : "", username, clientIp(req), false);
    saveDbLocked();
    audit("oauth_login_failed", clientIp(req), username);
    error = "Wrong username or password.";
    return false;
  }
  if (user.banned) {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    recordLoginLocked(user.id, username, clientIp(req), false);
    saveDbLocked();
    error = "This account is deactivated.";
    status = 403;
    return false;
  }
  if (user.totpEnabled) {
    std::string code = oauthFormValue(form, "totp");
    bool totpOk;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      totpOk = checkTotpLocked(user.id, user.totpSecretEnc, code, true);
      if (!totpOk) {
        recordLoginLocked(user.id, username, clientIp(req), false);
        saveDbLocked();
      }
    }
    if (!totpOk) {
      error = "Enter your 2FA code.";
      return false;
    }
  }
  accountSuccess(username);
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* fresh = findUserMutLocked(user.id);
    if (!fresh) {
      error = "Wrong username or password.";
      return false;
    }
    fresh->lastSeen = nowMs();
    recordLoginLocked(fresh->id, username, clientIp(req), true);
    sessionHeaders = startSessionLocked(*fresh);
    user = *fresh;
  }
  audit("oauth_login", clientIp(req), username);
  return true;
}

struct OAuthGrantResult {
  bool ok = false;
  int status = 400;
  std::string error = "invalid_grant";
  std::string description = "Grant is not valid.";
  OAuthTokens tokens;
  std::vector<std::string> scopes;
  User user;
};
static OAuthGrantResult oauthExchangeCode(const std::string& issuer,
                                          const OAuthClient& client,
                                          const std::string& code,
                                          const std::string& verifier,
                                          const std::string& redirectUri) {
  OAuthGrantResult result;
  if (code.empty() || code.size() > 512) {
    result.description = "Code is missing.";
    return result;
  }
  std::lock_guard<std::mutex> lock(g_dbMutex);
  oauthCleanupLocked();
  std::string hash = toHex(sha256(code));
  Json data;
  if (!oauthExtraDataLocked("oauth_code", hash, data)) {
    result.description = "Code is not valid or has expired.";
    return result;
  }
  if (data.getStr("clientId") != client.id) {
    result.description = "Code was issued to another client.";
    return result;
  }
  if (data.getStr("redirectUri") != redirectUri) {
    result.description = "Redirect URI does not match the code.";
    return result;
  }
  // Single use: burn the code before the PKCE check so a wrong verifier
  // cannot be retried against the same code.
  bool alreadyUsed = data.getBool("used");
  data.set("used", Json::boolean(true));
  oauthPutExtraLocked("oauth_code", data.getStr("userId"), hash, data);
  if (alreadyUsed || data.getInt("expires") <= nowSec()) {
    saveDbLocked();
    result.description = "Code is not valid or has expired.";
    return result;
  }
  std::string challenge = b64UrlEncode(sha256(verifier));
  if (verifier.size() < 43 || verifier.size() > 128 ||
      !constantTimeEqual(challenge, data.getStr("challenge"))) {
    saveDbLocked();
    result.description = "PKCE verification failed.";
    return result;
  }
  const User* user = findUserLocked(data.getStr("userId"));
  if (!user || user->bot || user->banned) {
    saveDbLocked();
    result.description = "Account is not active.";
    return result;
  }
  result.user = *user;
  result.scopes = oauthSplitScopes(data.getStr("scope"));
  // Issuer from authorize time, so a token call that arrives on a
  // different host still gets the iss discovery promised.
  std::string tokenIssuer = data.getStr("issuer");
  if (tokenIssuer.empty()) tokenIssuer = issuer;
  if (!oauthIssueTokensLocked(tokenIssuer, client, result.user,
                              result.scopes,
                              data.getStr("nonce"),
                              data.getInt("authTime"), "",
                              result.tokens) ||
      !saveDbLocked()) {
    result.status = 500;
    result.error = "server_error";
    result.description = "Could not issue tokens.";
    return result;
  }
  result.ok = true;
  result.status = 200;
  return result;
}
static OAuthGrantResult oauthRefreshGrant(const std::string& issuer,
                                          const OAuthClient& client,
                                          const std::string& refreshToken,
                                          const std::string& scopeRaw) {
  OAuthGrantResult result;
  if (refreshToken.empty() || refreshToken.size() > 512) {
    result.description = "Refresh token is missing.";
    return result;
  }
  std::lock_guard<std::mutex> lock(g_dbMutex);
  oauthCleanupLocked();
  std::string hash = toHex(sha256(refreshToken));
  Json data;
  if (!oauthExtraDataLocked("oauth_refresh", hash, data)) {
    result.description = "Refresh token is not valid or has expired.";
    return result;
  }
  std::string family = data.getStr("familyId");
  if (data.getBool("used") || data.getBool("revoked")) {
    // Reuse of a rotated token means it may have been stolen. Kill the
    // whole family, access tokens included.
    oauthRevokeFamilyLocked(family);
    saveDbLocked();
    result.description =
        "Refresh token was already used. Sign in again.";
    return result;
  }
  if (data.getStr("clientId") != client.id) {
    result.description = "Refresh token was issued to another client.";
    return result;
  }
  if (data.getInt("expires") <= nowSec()) {
    data.set("revoked", Json::boolean(true));
    oauthPutExtraLocked("oauth_refresh", data.getStr("userId"), hash, data);
    saveDbLocked();
    result.description = "Refresh token has expired.";
    return result;
  }
  std::vector<std::string> scopes =
      oauthSplitScopes(data.getStr("scope"));
  if (!containsId(scopes, "offline_access")) {
    oauthRevokeFamilyLocked(family);
    saveDbLocked();
    result.description = "Refresh token was not granted offline access.";
    return result;
  }
  if (!scopeRaw.empty()) {
    std::vector<std::string> wanted = oauthSplitScopes(scopeRaw);
    for (auto& scope : wanted) {
      if (!containsId(scopes, scope)) {
        result.error = "invalid_scope";
        result.description = "Scope is wider than the original grant.";
        return result;
      }
    }
    if (!containsId(wanted, "openid"))
      wanted.insert(wanted.begin(), "openid");
    scopes = wanted;
  }
  const User* user = findUserLocked(data.getStr("userId"));
  if (!user || user->bot || user->banned) {
    oauthRevokeFamilyLocked(family);
    saveDbLocked();
    result.description = "Account is not active.";
    return result;
  }
  result.user = *user;
  result.scopes = scopes;
  data.set("used", Json::boolean(true));
  oauthPutExtraLocked("oauth_refresh", result.user.id, hash, data);
  std::string tokenIssuer = data.getStr("issuer");
  if (tokenIssuer.empty()) tokenIssuer = issuer;
  if (!oauthIssueTokensLocked(tokenIssuer, client, result.user, scopes,
                              "",
                              data.getInt("authTime"), family,
                              result.tokens) ||
      !saveDbLocked()) {
    result.status = 500;
    result.error = "server_error";
    result.description = "Could not issue tokens.";
    return result;
  }
  result.ok = true;
  result.status = 200;
  return result;
}
// Access token lookup for userinfo and introspection. Caller holds lock.
static bool oauthAccessRecordLocked(const std::string& token, Json& data,
                                    User& user) {
  if (token.empty() || token.size() > 8192) return false;
  oauthCleanupLocked();
  if (!oauthExtraDataLocked("oauth_access", toHex(sha256(token)), data))
    return false;
  if (data.getBool("revoked") || data.getInt("expires") <= nowSec())
    return false;
  const User* found = findUserLocked(data.getStr("userId"));
  if (!found || found->bot || found->banned) return false;
  user = *found;
  return true;
}
static std::string oauthBearerToken(const Request& req) {
  std::string authz = req.header("authorization");
  if (authz.rfind("Bearer ", 0) == 0) return trim(authz.substr(7));
  if (toLower(authz).rfind("bearer ", 0) == 0)
    return trim(authz.substr(7));
  return "";
}

static Response handleOAuthProvider(const Request& req) {
  const std::string& route = req.path;
  std::string issuer = oauthIssuer(req);
  if (!rateAllow("oauth-ip:" + clientIp(req), 300, 600))
    return oauthError(429, "slow_down", "Too many attempts. Try again later.");
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!oauthEnsureProviderLocked())
      return oauthError(500, "server_error",
                        "SSO signing key is not available.");
  }

  if (route == "/.well-known/openid-configuration") {
    if (req.method != "GET" && req.method != "HEAD")
      return oauthError(405, "invalid_request", "Method not allowed.");
    Json root = Json::object();
    root.set("issuer", Json::string(issuer));
    root.set("authorization_endpoint",
             Json::string(issuer + "/oauth/authorize"));
    root.set("token_endpoint", Json::string(issuer + "/oauth/token"));
    root.set("userinfo_endpoint",
             Json::string(issuer + "/oauth/userinfo"));
    root.set("jwks_uri", Json::string(issuer + "/oauth/jwks"));
    root.set("revocation_endpoint",
             Json::string(issuer + "/oauth/revoke"));
    root.set("introspection_endpoint",
             Json::string(issuer + "/oauth/introspect"));
    root.set("end_session_endpoint",
             Json::string(issuer + "/oauth/end-session"));
    root.set("response_types_supported",
             oauthStrArray({"code"}));
    root.set("grant_types_supported",
             oauthStrArray({"authorization_code", "refresh_token"}));
    root.set("subject_types_supported", oauthStrArray({"public"}));
    root.set("id_token_signing_alg_values_supported",
             oauthStrArray({"RS256"}));
    root.set("scopes_supported", oauthStrArray(
        {"openid", "profile", "email", "offline_access", "groups"}));
    root.set("claims_supported", oauthStrArray(
        {"sub", "preferred_username", "name", "email",
         "email_verified", "picture", "role", "admin", "owner", "groups",
         "auth_time", "nonce", "at_hash"}));
    root.set("code_challenge_methods_supported", oauthStrArray({"S256"}));
    root.set("token_endpoint_auth_methods_supported", oauthStrArray(
        {"client_secret_basic", "client_secret_post", "none"}));
    root.set("revocation_endpoint_auth_methods_supported",
             oauthStrArray(
        {"client_secret_basic", "client_secret_post", "none"}));
    root.set("introspection_endpoint_auth_methods_supported",
             oauthStrArray(
        {"client_secret_basic", "client_secret_post", "none"}));
    Response res = jsonResponse(200, root);
    res.headers.push_back({"Cache-Control", "no-store"});
    return res;
  }
  if (route == "/oauth/jwks") {
    if (req.method != "GET" && req.method != "HEAD")
      return oauthError(405, "invalid_request", "Method not allowed.");
    Json root;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      root = oauthJwksLocked();
    }
    Response res = jsonResponse(200, root);
    res.headers.push_back({"Cache-Control", "public, max-age=300"});
    return res;
  }

  if (route == "/oauth/authorize") {
    if (req.method == "GET") {
      auto query = parseQuery(req.query);
      OAuthAuthorizeParams params = oauthParamsFrom(query);
      OAuthClient client;
      bool redirectSafe = false;
      std::string errorCode;
      std::string error;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        error = oauthValidateAuthorizeLocked(
            params, issuer, requestOrigin(req), client, redirectSafe,
            errorCode);
      }
      if (!error.empty()) {
        auditDetail("oauth_authorize_rejected",
                    "ip=" + clientIp(req) + " client=" + params.clientId);
        if (redirectSafe) {
          std::vector<std::pair<std::string, std::string>> fields = {
              {"error", errorCode}, {"error_description", error}};
          if (!params.state.empty())
            fields.push_back({"state", params.state});
          return oauthRedirectResponse(
              oauthRedirectWith(params.redirectUri, fields));
        }
        OAuthAuthorizeParams empty;
        return oauthErrorPage(400, "Sign in failed", error, empty);
      }
      AuthContext auth = authenticate(req);
      bool forceLogin = params.prompt == "login" ||
                        params.prompt == "select_account";
      if (!auth.ok || forceLogin) {
        if (params.prompt == "none") {
          std::vector<std::pair<std::string, std::string>> fields = {
              {"error", "login_required"},
              {"error_description", "Sign in is required."}};
          if (!params.state.empty())
            fields.push_back({"state", params.state});
          return oauthRedirectResponse(
              oauthRedirectWith(params.redirectUri, fields));
        }
        return oauthLoginPage(req, params, client, "", 200);
      }
      if (auth.user.banned)
        return oauthLoginPage(req, params, client,
                              "This account is deactivated.", 403);
      if (client.builtin && params.prompt != "consent")
        return oauthIssueCodeRedirect(req, params, client, auth.user,
                                      nowSec());
      if (params.prompt == "none") {
        std::vector<std::pair<std::string, std::string>> fields = {
            {"error", "consent_required"},
            {"error_description", "Consent is required."}};
        if (!params.state.empty())
          fields.push_back({"state", params.state});
        return oauthRedirectResponse(
            oauthRedirectWith(params.redirectUri, fields));
      }
      return oauthConsentPage(req, params, client, auth.user);
    }
    if (req.method == "POST") {
      auto form = oauthForm(req);
      OAuthAuthorizeParams params = oauthParamsFrom(form);
      OAuthClient client;
      bool redirectSafe = false;
      std::string errorCode;
      std::string error;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        error = oauthValidateAuthorizeLocked(
            params, issuer, requestOrigin(req), client, redirectSafe,
            errorCode);
      }
      if (!error.empty()) {
        if (redirectSafe) {
          std::vector<std::pair<std::string, std::string>> fields = {
              {"error", errorCode}, {"error_description", error}};
          if (!params.state.empty())
            fields.push_back({"state", params.state});
          return oauthRedirectResponse(
              oauthRedirectWith(params.redirectUri, fields));
        }
        OAuthAuthorizeParams empty;
        return oauthErrorPage(400, "Sign in failed", error, empty);
      }
      std::string action = oauthFormValue(form, "action");
      AuthContext auth = authenticate(req);
      if (action == "login" || action == "signup") {
        if (!oauthCheckFormCsrf(req, form, nullptr)) {
          audit("oauth_csrf_rejected", clientIp(req), "");
          return oauthLoginPage(req, params, client,
              "Invalid security token. Reload and try again.", 403);
        }
        User user;
        std::vector<std::pair<std::string, std::string>> sessionHeaders;
        std::string authError;
        int authStatus = 401;
        if (!oauthFormAuthenticate(req, form, user, sessionHeaders,
                                   authError, authStatus))
          return oauthLoginPage(req, params, client, authError,
                                authStatus);
        if (client.builtin) {
          Response res = oauthIssueCodeRedirect(
              req, params, client, user, nowSec());
          res.headers.insert(res.headers.end(), sessionHeaders.begin(),
                             sessionHeaders.end());
          return res;
        }
        Response page = oauthConsentPage(req, params, client, user);
        // The consent form needs the fresh session CSRF token, which is
        // in sessionHeaders. Swap the anonymous token in the page.
        std::string freshCsrf;
        for (auto& header : sessionHeaders) {
          if (header.second.rfind("hacko_csrf=", 0) == 0) {
            std::string value = header.second.substr(11);
            size_t semi = value.find(';');
            freshCsrf = value.substr(0, semi);
          }
        }
        if (!freshCsrf.empty()) {
          std::string old = req.cookie("hacko_csrf");
          if (!old.empty()) {
            size_t pos = 0;
            while ((pos = page.body.find(old, pos)) !=
                   std::string::npos) {
              page.body.replace(pos, old.size(), freshCsrf);
              pos += freshCsrf.size();
            }
          }
        }
        page.headers.insert(page.headers.end(), sessionHeaders.begin(),
                            sessionHeaders.end());
        return page;
      }
      if (action == "consent" || action == "deny") {
        if (!auth.ok)
          return oauthLoginPage(req, params, client,
                                "Sign in first.", 401);
        if (!oauthCheckFormCsrf(req, form, &auth)) {
          audit("oauth_csrf_rejected", clientIp(req), auth.user.username);
          return oauthErrorPage(
              403, "Sign in failed",
              "Invalid security token. Reload and try again.", params);
        }
        if (action == "deny") {
          audit("oauth_consent_denied", clientIp(req), auth.user.username);
          std::vector<std::pair<std::string, std::string>> fields = {
              {"error", "access_denied"},
              {"error_description", "The user denied access."}};
          if (!params.state.empty())
            fields.push_back({"state", params.state});
          return oauthRedirectResponse(
              oauthRedirectWith(params.redirectUri, fields));
        }
        auditDetail("oauth_consent_granted",
                    "ip=" + clientIp(req) + " user=" + auth.user.username +
                    " client=" + client.id);
        return oauthIssueCodeRedirect(req, params, client, auth.user,
                                      nowSec());
      }
      return oauthErrorPage(400, "Sign in failed",
                            "That sign in step is not valid. Try again.",
                            params);
    }
    return oauthError(405, "invalid_request", "Method not allowed.");
  }

  if (route == "/oauth/token") {
    if (req.method != "POST")
      return oauthError(405, "invalid_request", "Method not allowed.");
    if (!rateAllow("oauth-token-ip:" + clientIp(req), 120, 600))
      return oauthError(429, "slow_down",
                        "Too many attempts. Try again later.");
    auto form = oauthForm(req);
    OAuthClient client;
    std::string clientError;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!oauthAuthenticateClientLocked(req, form, client,
                                         clientError)) {
        auditDetail("oauth_client_auth_failed",
                    "ip=" + clientIp(req) + " client=" +
                    oauthFormValue(form, "client_id"));
        return oauthError(401, "invalid_client", clientError);
      }
    }
    std::string grant = oauthFormValue(form, "grant_type");
    OAuthGrantResult result;
    if (grant == "authorization_code") {
      result = oauthExchangeCode(
          issuer, client, oauthFormValue(form, "code"),
          oauthFormValue(form, "code_verifier"),
          oauthFormValue(form, "redirect_uri"));
    } else if (grant == "refresh_token") {
      result = oauthRefreshGrant(
          issuer, client, oauthFormValue(form, "refresh_token"),
          oauthFormValue(form, "scope"));
    } else {
      return oauthError(400, "unsupported_grant_type",
                        "Grant type is not supported.");
    }
    if (!result.ok) {
      auditDetail("oauth_token_rejected",
                  "ip=" + clientIp(req) + " client=" + client.id +
                  " grant=" + grant);
      return oauthError(result.status, result.error,
                        result.description);
    }
    auditDetail(grant == "refresh_token" ? "oauth_token_refreshed"
                                         : "oauth_token_issued",
                "ip=" + clientIp(req) + " user=" + result.user.username +
                " client=" + client.id);
    Response res = jsonResponse(
        200, oauthTokenJson(result.tokens, result.scopes));
    res.headers.push_back({"Cache-Control", "no-store"});
    res.headers.push_back({"Pragma", "no-cache"});
    return res;
  }

  if (route == "/oauth/userinfo") {
    if (req.method != "GET" && req.method != "POST")
      return oauthError(405, "invalid_request", "Method not allowed.");
    std::string token = oauthBearerToken(req);
    if (token.empty() && req.method == "POST") {
      auto form = oauthForm(req);
      token = oauthFormValue(form, "access_token");
    }
    Json data;
    User user;
    bool ok = false;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      ok = oauthAccessRecordLocked(token, data, user);
      if (ok) saveDbLocked();
    }
    if (!ok)
      return oauthError(401, "invalid_token",
                        "Access token is not valid or has expired.");
    Json claims = oauthClaimsLocked(
        user, oauthSplitScopes(data.getStr("scope")));
    Response res = jsonResponse(200, claims);
    res.headers.push_back({"Cache-Control", "no-store"});
    return res;
  }

  if (route == "/oauth/revoke" || route == "/oauth/introspect") {
    if (req.method != "POST")
      return oauthError(405, "invalid_request", "Method not allowed.");
    auto form = oauthForm(req);
    OAuthClient client;
    std::string clientError;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!oauthAuthenticateClientLocked(req, form, client,
                                         clientError))
        return oauthError(401, "invalid_client", clientError);
    }
    std::string token = oauthFormValue(form, "token");
    if (route == "/oauth/introspect") {
      Json root = Json::object();
      bool active = false;
      Json data;
      User user;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        if (oauthAccessRecordLocked(token, data, user) &&
            data.getStr("clientId") == client.id) {
          active = true;
          root.set("active", Json::boolean(true));
          root.set("client_id", Json::string(client.id));
          root.set("sub", Json::string(user.id));
          root.set("username", Json::string(user.username));
          root.set("scope", Json::string(data.getStr("scope")));
          root.set("token_type", Json::string("Bearer"));
          root.set("exp", Json::number(
              static_cast<double>(data.getInt("expires"))));
          root.set("iat", Json::number(static_cast<double>(
              data.getInt("created") / 1000)));
          std::string tokenIssuer = data.getStr("issuer");
          if (tokenIssuer.empty()) tokenIssuer = issuer;
          root.set("iss", Json::string(tokenIssuer));
          root.set("aud",
                   Json::string(tokenIssuer + "/oauth/userinfo"));
          root.set("jti", Json::string(data.getStr("jti")));
        }
        saveDbLocked();
      }
      if (!active) root.set("active", Json::boolean(false));
      Response res = jsonResponse(200, root);
      res.headers.push_back({"Cache-Control", "no-store"});
      return res;
    }
    // Revoke. Unknown tokens still get 200, per RFC 7009.
    if (!token.empty() && token.size() <= 8192) {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      std::string hash = toHex(sha256(token));
      Json data;
      if (oauthExtraDataLocked("oauth_refresh", hash, data) &&
          data.getStr("clientId") == client.id) {
        oauthRevokeFamilyLocked(data.getStr("familyId"));
        auditDetail("oauth_refresh_revoked",
                    "ip=" + clientIp(req) + " client=" + client.id);
      } else if (oauthExtraDataLocked("oauth_access", hash, data) &&
                 data.getStr("clientId") == client.id) {
        data.set("revoked", Json::boolean(true));
        oauthPutExtraLocked("oauth_access", data.getStr("userId"),
                            hash, data);
        auditDetail("oauth_access_revoked",
                    "ip=" + clientIp(req) + " client=" + client.id);
      }
      saveDbLocked();
    }
    Response res = jsonResponse(200, Json::object());
    res.headers.push_back({"Cache-Control", "no-store"});
    return res;
  }

  if (route == "/oauth/end-session" || route == "/oauth/logout") {
    auto values = req.method == "POST" ? oauthForm(req)
                                       : parseQuery(req.query);
    std::string postLogout =
        oauthFormValue(values, "post_logout_redirect_uri");
    std::string idTokenHint = oauthFormValue(values, "id_token_hint");
    std::string state = oauthFormValue(values, "state");
    std::string clientId = oauthFormValue(values, "client_id");
    bool hintOk = false;
    std::string hintSubject;
    if (!idTokenHint.empty()) {
      Json jwks, claims;
      std::string verifyError;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        jwks = oauthJwksLocked();
      }
      // Audience is the client that got the id token. Without a client
      // id, accept any audience from our own issuer by checking the
      // signature through a throwaway audience match below.
      Json payload;
      std::string payloadJson;
      size_t firstDot = idTokenHint.find('.');
      size_t secondDot = firstDot == std::string::npos
          ? std::string::npos : idTokenHint.find('.', firstDot + 1);
      if (firstDot != std::string::npos &&
          secondDot != std::string::npos &&
          b64UrlDecode(idTokenHint.substr(
              firstDot + 1, secondDot - firstDot - 1), payloadJson)) {
        JsonParser parser(payloadJson);
        if (parser.parse(payload) && payload.type == Json::Obj &&
            clientId.empty())
          clientId = payload.getStr("aud");
      }
      hintOk = !clientId.empty() &&
          verifyRs256Jwt(idTokenHint, jwks, issuer, clientId, "",
                         nowSec(), claims, verifyError);
      if (hintOk) hintSubject = claims.getStr("sub");
      else hintSubject.clear();
    }
    std::string origin = requestOrigin(req);
    bool redirectOk = postLogout.empty() ||
        postLogout == issuer || postLogout == issuer + "/" ||
        postLogout == origin || postLogout == origin + "/";
    if (!redirectOk && !clientId.empty()) {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      OAuthClient client;
      if (oauthLoadClientLocked(clientId, client))
        redirectOk =
            oauthRedirectAllowed(client, issuer, postLogout, origin) ||
            containsId(client.redirectUris, postLogout);
    }
    if (!redirectOk) {
      OAuthAuthorizeParams empty;
      return oauthErrorPage(400, "Sign out failed",
                            "Redirect URI is not valid.", empty);
    }
    AuthContext auth = authenticate(req);
    // A hint for a different account must not sign this session out
    // (and must not skip the confirmation / CSRF checks).
    if (hintOk && auth.ok && hintSubject != auth.user.id) hintOk = false;
    if (hintOk && !auth.ok) hintOk = false;
    if (req.method == "GET" && auth.ok && !hintOk) {
      Response res;
      std::string csrf = oauthCsrfToken(req, &res);
      std::string body =
          "<h1>Sign out of Hacko?</h1><p>Signed in as <strong>" +
          htmlEscape(auth.user.username) + "</strong>.</p>"
          "<form method=\"post\" action=\"/oauth/end-session\">"
          "<input type=\"hidden\" name=\"csrf\" value=\"" + csrf + "\">"
          "<input type=\"hidden\" name=\"post_logout_redirect_uri\" "
          "value=\"" + htmlEscape(postLogout) + "\">"
          "<input type=\"hidden\" name=\"state\" value=\"" +
          htmlEscape(state) + "\">"
          "<div class=\"row\"><button class=\"primary\" type=\"submit\">"
          "Sign out</button></div></form>";
      OAuthAuthorizeParams params;
      params.redirectUri = postLogout;
      Response page = oauthHtmlPage(200, "Sign out", body,
                                    oauthPageCsp(params));
      page.headers.insert(page.headers.end(), res.headers.begin(),
                          res.headers.end());
      return page;
    }
    if (req.method == "POST" && auth.ok && !hintOk &&
        !oauthCheckFormCsrf(req, values, &auth)) {
      OAuthAuthorizeParams empty;
      return oauthErrorPage(
          403, "Sign out failed",
          "Invalid security token. Reload and try again.", empty);
    }
    std::string refreshToken = oauthFormValue(values, "refresh_token");
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (auth.ok) g_db.sessions.erase(auth.sessionHash);
      if (!refreshToken.empty() && refreshToken.size() <= 8192) {
        Json data;
        std::string hash = toHex(sha256(refreshToken));
        if (oauthExtraDataLocked("oauth_refresh", hash, data) &&
            ((auth.ok && data.getStr("userId") == auth.user.id) ||
             (hintOk && data.getStr("userId") == hintSubject)))
          oauthRevokeFamilyLocked(data.getStr("familyId"));
      }
      saveDbLocked();
    }
    audit("oauth_end_session", clientIp(req),
          auth.ok ? auth.user.username : "");
    std::string location = postLogout.empty() ? "/" : postLogout;
    if (!state.empty())
      location = oauthRedirectWith(location, {{"state", state}});
    Response res = oauthRedirectResponse(location);
    res.headers.push_back(
        {"Set-Cookie", "hacko_session=" + cookieFlags(true, 0)});
    res.headers.push_back(
        {"Set-Cookie", "hacko_csrf=" + cookieFlags(false, 0)});
    return res;
  }

  return oauthError(404, "invalid_request", "Not found.");
}

static bool oauthValidRedirectUri(const std::string& uri) {
  if (uri.empty() || uri.size() > 2048 ||
      uri.find('#') != std::string::npos ||
      uri.find('*') != std::string::npos)
    return false;
  hc::Url url;
  if (!hc::parseUrl(uri, url)) return false;
  if (url.scheme == "https") return true;
  return url.scheme == "http" &&
      (url.host == "localhost" || url.host == "127.0.0.1" ||
       url.host == "::1");
}
static bool oauthValidClientId(const std::string& id) {
  if (id.size() < 3 || id.size() > 80) return false;
  for (char c : id) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    if (!ok) return false;
  }
  return true;
}
// Admin OAuth client CRUD and signing key rotation. Called from
// handleRealFeatures after auth and CSRF.
static bool handleOAuthAdmin(const Request& req, const AuthContext& auth,
                             const std::string& route,
                             const std::string& method,
                             const std::vector<std::string>& parts,
                             const Json& body, Response& out) {
  const User& user = auth.user;
  std::string issuer = oauthIssuer(req);
  bool clientsRoute = route == "/api/admin/oauth/clients" ||
      route == "/api/admin/sso/clients";
  bool clientRoute = parts.size() == 5 && parts[0] == "api" &&
      parts[1] == "admin" && parts[2] == "oauth" &&
      parts[3] == "clients";
  bool rotateSecretRoute = parts.size() == 6 && parts[0] == "api" &&
      parts[1] == "admin" && parts[2] == "oauth" &&
      parts[3] == "clients" && parts[5] == "rotate-secret";
  bool keysRoute = route == "/api/admin/oauth/keys" ||
      route == "/api/admin/oauth/keys/rotate";
  if (!clientsRoute && !clientRoute && !rotateSecretRoute && !keysRoute)
    return false;
  if (user.role != "owner")
    return featErr(out, 403, "Workspace owner only.");
  if (!rateAllow("oauth-admin:" + user.id, 120, 3600))
    return featErr(out, 429, "Slow down a bit.");

  if (keysRoute && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!oauthEnsureProviderLocked())
      return featErr(out, 500, "SSO signing key is not available.");
    std::vector<RsaSigningKey> keys;
    std::string activeKid;
    oauthLoadKeysLocked(keys, activeKid);
    Json list = Json::array();
    for (auto& key : keys) {
      Json item = Json::object();
      item.set("kid", Json::string(key.kid));
      item.set("alg", Json::string("RS256"));
      item.set("active", Json::boolean(key.kid == activeKid));
      list.arr.push_back(item);
    }
    Json root = Json::object();
    root.set("issuer", Json::string(issuer));
    root.set("activeKid", Json::string(activeKid));
    root.set("keys", list);
    root.set("jwksUri", Json::string(issuer + "/oauth/jwks"));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/oauth/keys/rotate" && method == "POST") {
    RsaSigningKey fresh;
    if (!generateRsaSigningKey(fresh))
      return featErr(out, 500, "Could not make a signing key.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!oauthEnsureProviderLocked())
      return featErr(out, 500, "SSO signing key is not available.");
    std::vector<RsaSigningKey> keys;
    std::string activeKid;
    oauthLoadKeysLocked(keys, activeKid);
    keys.push_back(fresh);
    if (keys.size() > 5) keys.erase(keys.begin(), keys.end() - 5);
    if (!oauthSaveKeysLocked(keys, fresh.kid))
      return featErr(out, 500, "Could not save the signing key.");
    audit("oauth_signing_key_rotated", req.ip, user.username);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("activeKid", Json::string(fresh.kid));
    root.set("kid", Json::string(fresh.kid));
    out = jsonResponse(200, root);
    return true;
  }

  if (clientsRoute && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!oauthEnsureProviderLocked())
      return featErr(out, 500, "SSO is not available.");
    Json list = Json::array();
    for (auto& client : oauthListClientsLocked())
      list.arr.push_back(oauthClientJson(client, issuer));
    Json root = Json::object();
    root.set("clients", list);
    root.set("issuer", Json::string(issuer));
    root.set("discoveryUrl", Json::string(
        issuer + "/.well-known/openid-configuration"));
    out = jsonResponse(200, root);
    return true;
  }

  auto readClientFields = [&](OAuthClient& client, bool creating,
                              std::string& error) {
    if (body.find("name")) client.name = trim(body.getStr("name"));
    if (client.name.empty() || client.name.size() > 80 ||
        hasControl(client.name, false) || !validUtf8(client.name)) {
      error = "Client name is not valid.";
      return false;
    }
    const Json* redirects = body.find("redirectUris");
    if (!redirects) redirects = body.find("redirect_uris");
    if (redirects || creating) {
      client.redirectUris.clear();
      if (redirects && redirects->type == Json::Arr) {
        if (redirects->arr.size() > 10) {
          error = "Too many redirect URIs.";
          return false;
        }
        for (auto& item : redirects->arr) {
          if (item.type != Json::Str ||
              !oauthValidRedirectUri(trim(item.str))) {
            error = "Redirect URIs must be https, or http on "
                    "localhost, with no fragment or wildcard.";
            return false;
          }
          if (!containsId(client.redirectUris, trim(item.str)))
            client.redirectUris.push_back(trim(item.str));
        }
      } else if (redirects && redirects->type == Json::Str) {
        std::string uri = trim(redirects->str);
        if (!oauthValidRedirectUri(uri)) {
          error = "Redirect URI is not valid.";
          return false;
        }
        client.redirectUris.push_back(uri);
      }
      if (client.redirectUris.empty()) {
        error = "At least one redirect URI is required.";
        return false;
      }
    }
    const Json* scopes = body.find("scopes");
    if (!scopes) scopes = body.find("scope");
    if (scopes || creating) {
      client.scopes.clear();
      if (scopes && scopes->type == Json::Arr) {
        for (auto& item : scopes->arr)
          if (item.type == Json::Str &&
              !containsId(client.scopes, item.str))
            client.scopes.push_back(item.str);
      } else if (scopes && scopes->type == Json::Str) {
        client.scopes = oauthSplitScopes(scopes->str);
      }
      if (client.scopes.empty())
        client.scopes = {"openid", "profile", "email"};
      if (!containsId(client.scopes, "openid"))
        client.scopes.insert(client.scopes.begin(), "openid");
      for (auto& scope : client.scopes) {
        if (!oauthScopeSupported(scope)) {
          error = "Scope is not supported.";
          return false;
        }
      }
    }
    if (body.find("public")) client.isPublic = body.getBool("public");
    if (body.find("confidential"))
      client.isPublic = !body.getBool("confidential");
    if (body.find("disabled")) client.disabled = body.getBool("disabled");
    return true;
  };

  if (clientsRoute && method == "POST") {
    OAuthClient client;
    client.id = trim(body.getStr("clientId"));
    if (client.id.empty()) client.id = trim(body.getStr("client_id"));
    if (client.id.empty()) client.id = "hacko_" + randomHex(8);
    if (!oauthValidClientId(client.id) ||
        client.id == OAUTH_BUILTIN_CLIENT)
      return featErr(out, 400, "Client ID is not valid.");
    client.isPublic = body.getBool("public");
    std::string error;
    if (!readClientFields(client, true, error))
      return featErr(out, 400, error);
    std::string secret;
    if (!client.isPublic) {
      secret = "hacko_secret_" + b64UrlEncode(randomBytes(32));
      client.secretHash = toHex(sha256(secret));
    }
    client.created = client.updated = nowMs();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!oauthEnsureProviderLocked())
        return featErr(out, 500, "SSO is not available.");
      OAuthClient existing;
      if (oauthLoadClientLocked(client.id, existing))
        return featErr(out, 409, "That client ID is taken.");
      long long count = 0;
      for (auto& extra : g_db.extras)
        if (extra.kind == "oauth_client") count++;
      if (count >= 100)
        return featErr(out, 400, "Too many OAuth clients.");
      oauthPutExtraLocked("oauth_client", user.id, client.id,
                          oauthClientData(client));
      if (!saveDbLocked())
        return featErr(out, 500, "Could not save the client.");
    }
    auditDetail("oauth_client_created",
                "ip=" + req.ip + " user=" + user.username +
                " client=" + client.id);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("client", oauthClientJson(client, issuer));
    root.set("clientId", Json::string(client.id));
    if (!secret.empty()) root.set("clientSecret", Json::string(secret));
    out = jsonResponse(201, root);
    return true;
  }

  std::string clientId = parts.size() >= 5 ? parts[4] : "";
  if (clientRoute && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    OAuthClient client;
    if (!oauthLoadClientLocked(clientId, client))
      return featErr(out, 404, "Client not found.");
    Json root = Json::object();
    root.set("client", oauthClientJson(client, issuer));
    out = jsonResponse(200, root);
    return true;
  }
  if (rotateSecretRoute && method == "POST") {
    if (clientId == OAUTH_BUILTIN_CLIENT)
      return featErr(out, 400, "The built-in client has no secret.");
    std::string secret = "hacko_secret_" + b64UrlEncode(randomBytes(32));
    OAuthClient client;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!oauthLoadClientLocked(clientId, client))
        return featErr(out, 404, "Client not found.");
      client.isPublic = false;
      client.secretHash = toHex(sha256(secret));
      client.updated = nowMs();
      oauthPutExtraLocked("oauth_client", user.id, client.id,
                          oauthClientData(client));
      if (!saveDbLocked())
        return featErr(out, 500, "Could not save the client.");
    }
    auditDetail("oauth_client_secret_rotated",
                "ip=" + req.ip + " user=" + user.username +
                " client=" + client.id);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("client", oauthClientJson(client, issuer));
    root.set("clientId", Json::string(client.id));
    root.set("clientSecret", Json::string(secret));
    out = jsonResponse(200, root);
    return true;
  }
  if (clientRoute && (method == "PATCH" || method == "PUT" ||
                      method == "POST")) {
    if (clientId == OAUTH_BUILTIN_CLIENT)
      return featErr(out, 400,
                     "The built-in client cannot be edited.");
    OAuthClient client;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!oauthLoadClientLocked(clientId, client))
        return featErr(out, 404, "Client not found.");
    }
    bool wasPublic = client.isPublic;
    std::string error;
    if (!readClientFields(client, false, error))
      return featErr(out, 400, error);
    std::string secret;
    if (wasPublic && !client.isPublic) {
      secret = "hacko_secret_" + b64UrlEncode(randomBytes(32));
      client.secretHash = toHex(sha256(secret));
    }
    if (client.isPublic) client.secretHash.clear();
    client.updated = nowMs();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      oauthPutExtraLocked("oauth_client", user.id, client.id,
                          oauthClientData(client));
      if (!saveDbLocked())
        return featErr(out, 500, "Could not save the client.");
    }
    auditDetail("oauth_client_updated",
                "ip=" + req.ip + " user=" + user.username +
                " client=" + client.id);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("client", oauthClientJson(client, issuer));
    if (!secret.empty()) root.set("clientSecret", Json::string(secret));
    out = jsonResponse(200, root);
    return true;
  }
  if (clientRoute && method == "DELETE") {
    if (clientId == OAUTH_BUILTIN_CLIENT)
      return featErr(out, 400,
                     "The built-in client cannot be deleted.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    OAuthClient client;
    if (!oauthLoadClientLocked(clientId, client))
      return featErr(out, 404, "Client not found.");
    g_db.extras.erase(std::remove_if(
        g_db.extras.begin(), g_db.extras.end(),
        [&](const Extra& extra) {
          if (extra.kind == "oauth_client" &&
              extra.targetId == clientId)
            return true;
          if (extra.kind != "oauth_code" &&
              extra.kind != "oauth_access" &&
              extra.kind != "oauth_refresh")
            return false;
          Json data;
          return extraData(extra, data) &&
                 data.getStr("clientId") == clientId;
        }), g_db.extras.end());
    if (!saveDbLocked())
      return featErr(out, 500, "Could not delete the client.");
    auditDetail("oauth_client_deleted",
                "ip=" + req.ip + " user=" + user.username +
                " client=" + clientId);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    out = jsonResponse(200, root);
    return true;
  }
  return featErr(out, 405, "Method not allowed.");
}

// Public OIDC routes: config for the login page, start and callback.
static Response handleOidcPublic(const Request& req) {
  const std::string& route = req.path;
  if (req.method != "GET")
    return oidcFail(req, 405, "Method not allowed.");
  if (route == "/api/auth/oidc/config" || route == "/api/auth/sso/config") {
    OidcConfig config;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      config = loadOidcConfigLocked();
    }
    Json root = Json::object();
    bool enabled = config.mode == "builtin" ||
        (config.mode == "external" && config.enabled &&
         !config.issuer.empty() && !config.clientId.empty());
    std::string providerName = config.providerName;
    if (providerName.empty())
      providerName = config.mode == "builtin" ? "Hacko SSO" : "SSO";
    root.set("enabled", Json::boolean(enabled));
    root.set("mode", Json::string(config.mode));
    root.set("builtin", Json::boolean(config.mode == "builtin"));
    root.set("providerName", Json::string(providerName));
    root.set("label", Json::string(providerName));
    root.set("issuer", Json::string(config.mode == "builtin"
        ? oauthIssuer(req) : config.issuer));
    root.set("startUrl", Json::string(enabled ? "/api/auth/oidc/start" : ""));
    root.set("loginSupported", Json::boolean(true));
    return jsonResponse(200, root);
  }
  if (!rateAllow("oidc-ip:" + clientIp(req), 60, 600))
    return oidcFail(req, 429, "Too many attempts. Try again later.");
  OidcConfig config;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    config = loadOidcConfigLocked();
  }
  bool builtin = config.mode == "builtin";
  if (config.mode == "off" ||
      (!builtin && (!config.enabled || config.issuer.empty() ||
                    config.clientId.empty())))
    return oidcFail(req, 404, "SSO is not enabled.");
  if (route == "/api/auth/oidc/start") {
    auto startQuery = parseQuery(req.query);
    std::string linkParam = startQuery.count("link")
        ? toLower(startQuery["link"]) : "";
    std::string intentParam = startQuery.count("intent")
        ? toLower(startQuery["intent"]) : "";
    bool linkIntent = linkParam == "1" || linkParam == "true" ||
                      linkParam == "yes" || intentParam == "link" ||
                      intentParam == "1";
    AuthContext linkAuth;
    if (linkIntent) {
      linkAuth = authenticate(req);
      if (!linkAuth.ok)
        return oidcFail(req, 401,
            "Sign in with your password first, then link SSO.");
    }
    OidcDiscovery discovery;
    std::string error;
    if (builtin) {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!oauthEnsureProviderLocked())
        return oidcFail(req, 500, "SSO is not available.");
      discovery.issuer = oauthIssuer(req);
      discovery.authorizationEndpoint =
          requestOrigin(req) + "/oauth/authorize";
      discovery.tokenEndpoint = discovery.issuer + "/oauth/token";
      discovery.jwksUri = discovery.issuer + "/oauth/jwks";
    } else if (!oidcDiscover(config, discovery, error)) {
      return oidcFail(req, 502, error);
    }
    std::string state = randomHex(24);
    std::string nonce = randomHex(24);
    std::string verifier = b64UrlEncode(randomBytes(32));
    std::string challenge = b64UrlEncode(sha256(verifier));
    std::string redirectUri = oidcRedirectUri(req, config);
    if (linkIntent) {
      // Link intent lives server-side, bound to this session and to
      // the one state value.
      std::lock_guard<std::mutex> lock(g_dbMutex);
      Json intent = Json::object();
      intent.set("userId", Json::string(linkAuth.user.id));
      intent.set("sessionHash", Json::string(linkAuth.sessionHash));
      intent.set("expires", Json::number(
          static_cast<double>(nowMs() + 10LL * 60 * 1000)));
      upsertExtraLocked("oidc_link_intent", linkAuth.user.id, "",
                        toHex(sha256(state)), intent);
      saveDbLocked();
    }
    std::string scopes = builtin
        ? "openid email profile offline_access" : config.scopes;
    if (scopes.find("openid") == std::string::npos)
      scopes = "openid " + scopes;
    std::string location = discovery.authorizationEndpoint;
    location += location.find('?') == std::string::npos ? "?" : "&";
    location += formEncode({
        {"response_type", "code"},
        {"client_id", builtin ? std::string(OAUTH_BUILTIN_CLIENT)
                              : config.clientId},
        {"redirect_uri", redirectUri},
        {"scope", scopes},
        {"state", state},
        {"nonce", nonce},
        {"code_challenge", challenge},
        {"code_challenge_method", "S256"}});
    Response res;
    res.status = 302;
    res.contentType = "text/plain; charset=utf-8";
    res.headers.push_back({"Location", location});
    res.headers.push_back({"Set-Cookie", oidcCookie("hacko_oidc_state", state, 600)});
    res.headers.push_back({"Set-Cookie", oidcCookie("hacko_oidc_nonce", nonce, 600)});
    res.headers.push_back(
        {"Set-Cookie", oidcCookie("hacko_oidc_verifier", verifier, 600)});
    res.headers.push_back({"Set-Cookie", oidcCookie(
        "hacko_oidc_redirect", b64UrlEncode(redirectUri), 600)});
    audit("oidc_start", clientIp(req), "");
    return res;
  }
  if (route == "/api/auth/oidc/callback") {
    auto query = parseQuery(req.query);
    std::string code = query.count("code") ? query["code"] : "";
    std::string state = query.count("state") ? query["state"] : "";
    std::string cookieState = req.cookie("hacko_oidc_state");
    std::string nonce = req.cookie("hacko_oidc_nonce");
    std::string verifier = req.cookie("hacko_oidc_verifier");
    std::string redirectUri;
    if (!b64UrlDecode(req.cookie("hacko_oidc_redirect"), redirectUri) ||
        redirectUri.empty())
      redirectUri = oidcRedirectUri(req, config);
    if (!query["error"].empty())
      return oidcFail(req, 400, "Sign in was cancelled or refused.");
    if (code.empty() || code.size() > 2048)
      return oidcFail(req, 400, "Sign in failed. Try again.");
    if (cookieState.empty() || state.empty() ||
        !constantTimeEqual(state, cookieState) || nonce.empty() ||
        verifier.size() < 43) {
      audit("oidc_state_mismatch", clientIp(req), "");
      return oidcFail(req, 400, "Sign in failed. Try again.");
    }
    OidcDiscovery discovery;
    std::string error;
    Json claims;
    if (builtin) {
      discovery.issuer = oauthIssuer(req);
      discovery.authorizationEndpoint =
          discovery.issuer + "/oauth/authorize";
      discovery.tokenEndpoint = discovery.issuer + "/oauth/token";
      discovery.jwksUri = discovery.issuer + "/oauth/jwks";
      OAuthClient client = oauthBuiltinClient();
      OAuthGrantResult grant = oauthExchangeCode(
          discovery.issuer, client, code, verifier, redirectUri);
      if (!grant.ok) {
        audit("oauth_builtin_token_rejected", clientIp(req), "");
        return oidcFail(req, 401, "Sign in failed. Try again.");
      }
      Json jwks;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        jwks = oauthJwksLocked();
      }
      std::string verifyError;
      if (!verifyRs256Jwt(grant.tokens.idToken, jwks, discovery.issuer,
                          OAUTH_BUILTIN_CLIENT, nonce, nowSec(), claims,
                          verifyError)) {
        audit("oauth_builtin_verify_failed", clientIp(req), "");
        return oidcFail(req, 401, verifyError);
      }
    } else {
    if (!oidcDiscover(config, discovery, error))
      return oidcFail(req, 502, error);
    std::vector<std::pair<std::string, std::string>> form = {
        {"grant_type", "authorization_code"},
        {"code", code},
        {"redirect_uri", redirectUri},
        {"code_verifier", verifier}};
    std::vector<std::pair<std::string, std::string>> headers = {
        {"Accept", "application/json"},
        {"Content-Type", "application/x-www-form-urlencoded"}};
    if (!config.clientSecret.empty()) {
      headers.push_back({"Authorization", "Basic " + b64Encode(
          config.clientId + ":" + config.clientSecret)});
    } else {
      form.push_back({"client_id", config.clientId});
    }
    hc::Options tokenOpts = oidcHttpOptions();
    tokenOpts.maxRedirects = 0;
    hc::Result tokenRes = hc::request("POST", discovery.tokenEndpoint,
                                      headers, formEncode(form), tokenOpts);
    if (!tokenRes.error.empty() || tokenRes.status != 200) {
      audit("oidc_token_failed", clientIp(req), "");
      return oidcFail(req, 502, "Sign in failed at the provider.");
    }
    Json tokenDoc;
    JsonParser tokenParser(tokenRes.body);
    if (!tokenParser.parse(tokenDoc) || tokenDoc.type != Json::Obj)
      return oidcFail(req, 502, "The sign in provider sent a bad reply.");
    std::string idToken = tokenDoc.getStr("id_token");
    if (idToken.empty() || idToken.size() > 16384)
      return oidcFail(req, 502, "The sign in provider sent no id token.");
    Json jwks;
    if (!fetchOidcJson(discovery.jwksUri, false, jwks, error))
      return oidcFail(req, 502, error);
    std::string verifyError;
    bool verified = verifyRs256Jwt(idToken, jwks, discovery.issuer,
                                   config.clientId, nonce, nowSec(), claims,
                                   verifyError);
    if (!verified &&
        verifyError.find("provider key was not found") != std::string::npos) {
      // Key rotation at the provider: fetch fresh keys and try once.
      if (fetchOidcJson(discovery.jwksUri, true, jwks, error))
        verified = verifyRs256Jwt(idToken, jwks, discovery.issuer,
                                  config.clientId, nonce, nowSec(), claims,
                                  verifyError);
    }
    if (!verified) {
      audit("oidc_verify_failed", clientIp(req), "");
      return oidcFail(req, 401, verifyError);
    }
    }
    std::string sub = claims.getStr("sub");
    std::string email = trim(claims.getStr("email"));
    if (!validEmail(email) || email.empty()) email.clear();
    const Json* emailVerified = claims.find("email_verified");
    // Only an explicit true counts. A missing or string claim is
    // not verified, so the email cannot link or be stored.
    bool emailIsVerified = emailVerified &&
        emailVerified->type == Json::Bool && emailVerified->b;
    if (!emailIsVerified) email.clear();
    std::string displayName = trim(claims.getStr("name"));
    if (displayName.size() > 40 || hasControl(displayName, false) ||
        !validUtf8(displayName))
      displayName.clear();
    std::string identityTarget =
        toHex(sha256(discovery.issuer + "|" + sub));
    Response res;
    res.status = 302;
    res.contentType = "text/plain; charset=utf-8";
    Json joined = Json::object();
    bool createdUser = false;
    std::string usernameForAudit;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      User* user = nullptr;
      Extra* identity = nullptr;
      for (auto& extra : g_db.extras)
        if (extra.kind == "oidc_identity" &&
            extra.targetId == identityTarget)
          identity = &extra;
      if (identity) user = findUserMutLocked(identity->ownerId);
      // Signed-in link flow: intent stored server-side at start,
      // bound to that session. Links to that account and no other.
      {
        std::string intentTarget = toHex(sha256(state));
        Extra* intentExtra = nullptr;
        for (auto& extra : g_db.extras)
          if (extra.kind == "oidc_link_intent" &&
              extra.targetId == intentTarget)
            intentExtra = &extra;
        if (intentExtra) {
          Json intent;
          extraData(*intentExtra, intent);
          std::string intentUserId = intent.getStr("userId");
          std::string intentSession = intent.getStr("sessionHash");
          long long intentExpires = intent.getInt("expires");
          g_db.extras.erase(std::remove_if(
              g_db.extras.begin(), g_db.extras.end(),
              [&](const Extra& e) {
                return e.kind == "oidc_link_intent" &&
                       e.targetId == intentTarget;
              }), g_db.extras.end());
          AuthContext auth;
          {
            // authenticate() takes the mutex, so check the session
            // directly here instead.
            std::string token = req.cookie("hacko_session");
            std::string hash = isHexToken(token)
                ? toHex(sha256(token)) : "";
            auto sessionIt = g_db.sessions.find(hash);
            if (sessionIt != g_db.sessions.end() &&
                sessionIt->second.expires > nowSec()) {
              const User* sessionUser =
                  findUserLocked(sessionIt->second.userId);
              if (sessionUser && !sessionUser->bot &&
                  !sessionUser->banned) {
                auth.user = *sessionUser;
                auth.sessionHash = hash;
                auth.ok = true;
              }
            }
          }
          if (!auth.ok || auth.sessionHash != intentSession ||
              auth.user.id != intentUserId ||
              intentExpires <= nowMs())
            return oidcFail(req, 403,
                "Sign in with your password first, then link SSO.");
          if (user && user->id != auth.user.id)
            return oidcFail(req, 403,
                "That SSO account is already linked to another user.");
          if (!email.empty()) {
            for (auto& candidate : g_db.users) {
              if (candidate.bot || candidate.email.empty()) continue;
              if (toLower(candidate.email) == toLower(email) &&
                  candidate.id != auth.user.id &&
                  isAdminOrAbove(candidate))
                return oidcFail(req, 403,
                    "Sign in with your password first, then link SSO.");
            }
          }
          user = findUserMutLocked(auth.user.id);
        }
      }
      // Built-in provider: sub is the Hacko user id, already
      // authenticated by password in the authorize step.
      if (!user && builtin) user = findUserMutLocked(sub);
      if (!user && !email.empty()) {
        for (auto& candidate : g_db.users) {
          if (candidate.bot || candidate.email.empty()) continue;
          if (toLower(candidate.email) == toLower(email)) {
            // Never auto-link an admin or owner by email claim.
            if (isAdminOrAbove(candidate))
              return oidcFail(req, 403,
                  "Sign in with your password first, then link SSO.");
            user = &candidate;
            break;
          }
        }
      }
      if (user && user->bot) user = nullptr;
      if (user && user->banned)
        return oidcFail(req, 403, "This account is deactivated.");
      if (!user) {
        if (inviteOnlySignup()) {
          bool anyReal = false;
          for (auto& candidate : g_db.users)
            if (!candidate.bot) anyReal = true;
          if (anyReal)
            return oidcFail(req, 403, inviteSignupError(""));
        }
        std::string base = sanitizeSsoUsername(
            claims.getStr("preferred_username"));
        if (!validUsername(base) && !email.empty())
          base = sanitizeSsoUsername(email.substr(0, email.find('@')));
        if (!validUsername(base)) base = sanitizeSsoUsername(displayName);
        if (!validUsername(base)) base = "user";
        std::string username = base;
        for (int attempt = 0; attempt < 100; attempt++) {
          bool taken = false;
          for (auto& candidate : g_db.users)
            if (candidate.username == username) taken = true;
          if (!taken && validUsername(username)) break;
          std::string suffix = attempt == 0
              ? std::to_string(2 + (nowMs() % 97))
              : randomHex(2);
          std::string stem = base;
          if (stem.size() + suffix.size() > 24)
            stem = stem.substr(0, 24 - suffix.size());
          username = stem + suffix;
        }
        if (!validUsername(username))
          return oidcFail(req, 500, "Could not create your account.");
        User fresh;
        fresh.id = makeId("u");
        fresh.username = username;
        fresh.displayName = displayName.empty() ? username : displayName;
        fresh.email = email;
        std::string salt = randomBytes(16);
        fresh.saltHex = toHex(salt);
        fresh.hashHex = toHex(pbkdf2Sha256(randomHex(32), salt,
                                           PBKDF2_ITERATIONS, 32));
        fresh.iterations = PBKDF2_ITERATIONS;
        fresh.created = nowMs();
        fresh.lastSeen = nowMs();
        bool anyReal = false;
        for (auto& candidate : g_db.users)
          if (!candidate.bot) anyReal = true;
        fresh.role = anyReal ? "member" : "owner";
        syncAdminFlag(fresh);
        g_db.users.push_back(fresh);
        ensureOrgsLocked();
        user = &g_db.users.back();
        createdUser = true;
        joined.set("user", publicUserLocked(*user, onlineUsers()));
      }
      if (user->email.empty() && !email.empty()) user->email = email;
      if (!displayName.empty() && user->displayName == user->username)
        user->displayName = displayName;
      user->lastSeen = nowMs();
      Json identityData = Json::object();
      identityData.set("iss", Json::string(discovery.issuer));
      identityData.set("sub", Json::string(sub));
      identityData.set("email", Json::string(email));
      upsertExtraLocked("oidc_identity", user->id, "", identityTarget,
                        identityData);
      recordLoginLocked(user->id, user->username, clientIp(req), true);
      usernameForAudit = user->username;
      res.headers = startSessionLocked(*user);
    }
    res.headers.push_back({"Location", "/"});
    for (const char* name : {"hacko_oidc_state", "hacko_oidc_nonce",
                             "hacko_oidc_verifier", "hacko_oidc_redirect"})
      res.headers.push_back({"Set-Cookie", oidcCookie(name, "", 0)});
    audit(createdUser ? "oidc_signup" : "oidc_login", clientIp(req),
          usernameForAudit);
    if (createdUser) broadcast("user_joined", joined, nullptr);
    return res;
  }
  return oidcFail(req, 404, "Not found.");
}

// ---- SCIM 2.0 provisioning ----
// Bearer tokens are made by an admin (see /api/admin/scim/tokens) and
// stored hashed in internal scim_token extras. Users map to Hacko
// accounts: active=false deactivates (banned, sessions dropped, sign in
// refused). Groups map to scim_group extras and mirror into a user_group
// extra so group mentions work. externalId and the original userName
// live in a scim_user extra per account.
static const char* SCIM_USER_SCHEMA =
    "urn:ietf:params:scim:schemas:core:2.0:User";
static const char* SCIM_GROUP_SCHEMA =
    "urn:ietf:params:scim:schemas:core:2.0:Group";
static const char* SCIM_LIST_SCHEMA =
    "urn:ietf:params:scim:api:messages:2.0:ListResponse";
static const char* SCIM_ERROR_SCHEMA =
    "urn:ietf:params:scim:api:messages:2.0:Error";
static Response scimResponse(int status, const Json& body) {
  Response res = jsonResponse(status, body);
  res.contentType = "application/scim+json; charset=utf-8";
  return res;
}
static Response scimError(int status, const std::string& detail,
                          const std::string& scimType = "") {
  Json root = Json::object();
  Json schemas = Json::array();
  schemas.arr.push_back(Json::string(SCIM_ERROR_SCHEMA));
  root.set("schemas", schemas);
  root.set("status", Json::string(std::to_string(status)));
  if (!scimType.empty()) root.set("scimType", Json::string(scimType));
  root.set("detail", Json::string(detail));
  return scimResponse(status, root);
}
static bool parseScimBody(const Request& req, Json& out) {
  if (req.body.empty()) { out = Json::object(); return true; }
  std::string type = toLower(req.header("content-type"));
  if (type.rfind("application/scim+json", 0) != 0 &&
      type.rfind("application/json", 0) != 0)
    return false;
  JsonParser parser(req.body);
  return parser.parse(out) && out.type == Json::Obj;
}
// Caller holds g_dbMutex.
static Json scimUserDataLocked(const std::string& userId) {
  Extra* extra = findExtraLocked("scim_user", userId, userId);
  Json data = Json::object();
  if (extra) extraData(*extra, data);
  return data;
}
// Caller holds g_dbMutex.
static Json scimUserJsonLocked(const User& user) {
  Json data = scimUserDataLocked(user.id);
  Json root = Json::object();
  Json schemas = Json::array();
  schemas.arr.push_back(Json::string(SCIM_USER_SCHEMA));
  root.set("schemas", schemas);
  root.set("id", Json::string(user.id));
  std::string externalId = data.getStr("externalId");
  if (!externalId.empty()) root.set("externalId", Json::string(externalId));
  std::string userName = data.getStr("userName");
  root.set("userName", Json::string(userName.empty() ? user.username
                                                     : userName));
  root.set("displayName", Json::string(
      user.displayName.empty() ? user.username : user.displayName));
  Json name = Json::object();
  name.set("formatted", Json::string(
      user.displayName.empty() ? user.username : user.displayName));
  root.set("name", name);
  root.set("active", Json::boolean(!user.banned));
  Json emails = Json::array();
  if (!user.email.empty()) {
    Json email = Json::object();
    email.set("value", Json::string(user.email));
    email.set("type", Json::string("work"));
    email.set("primary", Json::boolean(true));
    emails.arr.push_back(email);
  }
  root.set("emails", emails);
  Json groups = Json::array();
  for (auto& extra : g_db.extras) {
    if (extra.kind != "scim_group") continue;
    Json groupData;
    if (!extraData(extra, groupData)) continue;
    const Json* members = groupData.find("members");
    if (!members || members->type != Json::Arr) continue;
    for (auto& member : members->arr) {
      if (member.type == Json::Str && member.str == user.id) {
        Json group = Json::object();
        group.set("value", Json::string(extra.id));
        group.set("display", Json::string(groupData.getStr("displayName")));
        group.set("$ref", Json::string("/scim/v2/Groups/" + extra.id));
        groups.arr.push_back(group);
      }
    }
  }
  root.set("groups", groups);
  Json meta = Json::object();
  meta.set("resourceType", Json::string("User"));
  meta.set("created", Json::string(isoTimeUtc(user.created)));
  meta.set("lastModified", Json::string(
      isoTimeUtc(user.lastSeen > user.created ? user.lastSeen
                                              : user.created)));
  meta.set("location", Json::string("/scim/v2/Users/" + user.id));
  root.set("meta", meta);
  return root;
}
// Caller holds g_dbMutex.
static Json scimGroupJsonLocked(const Extra& extra) {
  Json data;
  extraData(extra, data);
  Json root = Json::object();
  Json schemas = Json::array();
  schemas.arr.push_back(Json::string(SCIM_GROUP_SCHEMA));
  root.set("schemas", schemas);
  root.set("id", Json::string(extra.id));
  std::string externalId = data.getStr("externalId");
  if (!externalId.empty()) root.set("externalId", Json::string(externalId));
  root.set("displayName", Json::string(data.getStr("displayName")));
  Json members = Json::array();
  const Json* memberList = data.find("members");
  if (memberList && memberList->type == Json::Arr) {
    for (auto& member : memberList->arr) {
      if (member.type != Json::Str) continue;
      const User* user = findUserLocked(member.str);
      if (!user) continue;
      Json entry = Json::object();
      entry.set("value", Json::string(user->id));
      entry.set("display", Json::string(user->username));
      entry.set("$ref", Json::string("/scim/v2/Users/" + user->id));
      members.arr.push_back(entry);
    }
  }
  root.set("members", members);
  Json meta = Json::object();
  meta.set("resourceType", Json::string("Group"));
  meta.set("created", Json::string(isoTimeUtc(extra.created)));
  meta.set("lastModified", Json::string(isoTimeUtc(extra.updated)));
  meta.set("location", Json::string("/scim/v2/Groups/" + extra.id));
  root.set("meta", meta);
  return root;
}
// Mirrors a SCIM group into a user_group extra for group mentions.
// Caller holds g_dbMutex. Does not save.
static void syncScimUserGroupLocked(const Extra& group) {
  Json data;
  extraData(group, data);
  std::string displayName = data.getStr("displayName");
  std::string handle;
  for (char c : toLower(displayName)) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_';
    handle += ok ? c : '-';
  }
  while (!handle.empty() && handle.front() == '-') handle.erase(handle.begin());
  while (!handle.empty() && handle.back() == '-') handle.pop_back();
  if (handle.empty()) handle = "group";
  if (handle.size() > 40) handle = handle.substr(0, 40);
  // Keep handles unique across user groups that are not this one.
  for (int attempt = 0; attempt < 50; attempt++) {
    std::string candidate = attempt == 0
        ? handle : handle + "-" + std::to_string(attempt + 1);
    bool taken = false;
    for (auto& extra : g_db.extras) {
      if (extra.kind != "user_group" || extra.targetId == group.id) continue;
      Json other;
      if (extraData(extra, other) && other.getStr("handle") == candidate)
        taken = true;
    }
    if (!taken) { handle = candidate; break; }
  }
  Json members = Json::array();
  const Json* memberList = data.find("members");
  if (memberList && memberList->type == Json::Arr) members = *memberList;
  Json groupData = Json::object();
  groupData.set("handle", Json::string(handle));
  groupData.set("name", Json::string(displayName));
  groupData.set("description", Json::string(""));
  groupData.set("members", members);
  groupData.set("scimGroupId", Json::string(group.id));
  upsertExtraLocked("user_group", "u_hacko", "", group.id, groupData);
}
struct ScimFilter {
  bool present = false;
  bool valid = true;
  std::string attr;   // lower case
  std::string value;
};
// Parses: attr eq "value"  (value may be true or false unquoted)
static ScimFilter parseScimFilter(const std::string& raw) {
  ScimFilter filter;
  std::string text = trim(raw);
  if (text.empty()) return filter;
  filter.present = true;
  size_t pos = 0;
  auto readWord = [&]() {
    size_t start = pos;
    while (pos < text.size() && text[pos] != ' ' && text[pos] != '\t') pos++;
    return text.substr(start, pos - start);
  };
  auto skipSpaces = [&]() {
    while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t')) pos++;
  };
  std::string attr = readWord();
  skipSpaces();
  std::string op = toLower(readWord());
  skipSpaces();
  if (attr.empty() || op != "eq" || pos >= text.size()) {
    filter.valid = false;
    return filter;
  }
  if (text[pos] == '"') {
    std::string value;
    pos++;
    bool closed = false;
    while (pos < text.size()) {
      char c = text[pos++];
      if (c == '\\' && pos < text.size()) { value += text[pos++]; continue; }
      if (c == '"') { closed = true; break; }
      value += c;
    }
    if (!closed) { filter.valid = false; return filter; }
    skipSpaces();
    if (pos != text.size()) { filter.valid = false; return filter; }
    filter.value = value;
  } else {
    std::string value = readWord();
    skipSpaces();
    if (pos != text.size() || (value != "true" && value != "false")) {
      filter.valid = false;
      return filter;
    }
    filter.value = value;
  }
  filter.attr = toLower(attr);
  // Strip a schema urn prefix if the client sent one.
  size_t colon = filter.attr.rfind(':');
  if (colon != std::string::npos) filter.attr = filter.attr.substr(colon + 1);
  return filter;
}
static void scimPagination(const std::map<std::string, std::string>& query,
                           long long& startIndex, long long& count) {
  startIndex = 1;
  count = 100;
  if (query.count("startIndex"))
    startIndex = std::atoll(query.at("startIndex").c_str());
  if (query.count("count")) count = std::atoll(query.at("count").c_str());
  if (startIndex < 1) startIndex = 1;
  if (count < 0) count = 0;
  if (count > 200) count = 200;
}
static Json scimListResponse(const Json& resources, long long total,
                             long long startIndex) {
  Json root = Json::object();
  Json schemas = Json::array();
  schemas.arr.push_back(Json::string(SCIM_LIST_SCHEMA));
  root.set("schemas", schemas);
  root.set("totalResults", Json::number(static_cast<double>(total)));
  root.set("startIndex", Json::number(static_cast<double>(startIndex)));
  root.set("itemsPerPage",
           Json::number(static_cast<double>(resources.arr.size())));
  root.set("Resources", resources);
  return root;
}
// Checks the bearer token. Caller does not hold g_dbMutex.
static bool scimAuthorized(const Request& req) {
  std::string authz = req.header("authorization");
  if (authz.rfind("Bearer ", 0) != 0) return false;
  std::string token = trim(authz.substr(7));
  if (token.empty() || token.size() > 200) return false;
  std::string hash = toHex(sha256(token));
  std::lock_guard<std::mutex> lock(g_dbMutex);
  for (auto& extra : g_db.extras) {
    if (extra.kind != "scim_token") continue;
    Json data;
    if (!extraData(extra, data)) continue;
    std::string stored = data.getStr("tokenHash");
    if (stored.empty() || !constantTimeEqual(stored, hash)) continue;
    long long lastUsed = data.getInt("lastUsedAt");
    if (nowMs() - lastUsed > 60000) {
      data.set("lastUsedAt", Json::number(static_cast<double>(nowMs())));
      extra.dataJson = jsonStringify(data);
      extra.updated = nowMs();
      saveDbLocked();
    }
    return true;
  }
  return false;
}
// Pulls a primary email out of a SCIM user body.
static std::string scimEmailFrom(const Json& body) {
  const Json* emails = body.find("emails");
  if (emails && emails->type == Json::Arr) {
    std::string first;
    for (auto& email : emails->arr) {
      if (email.type == Json::Str && first.empty()) first = email.str;
      if (email.type != Json::Obj) continue;
      std::string value = trim(email.getStr("value"));
      if (value.empty()) continue;
      if (first.empty()) first = value;
      if (email.getBool("primary")) return value;
    }
    return first;
  }
  return "";
}
static std::string scimDisplayNameFrom(const Json& body) {
  std::string displayName = trim(body.getStr("displayName"));
  if (!displayName.empty()) return displayName;
  const Json* name = body.find("name");
  if (name && name->type == Json::Obj) {
    displayName = trim(name->getStr("formatted"));
    if (!displayName.empty()) return displayName;
    std::string given = trim(name->getStr("givenName"));
    std::string family = trim(name->getStr("familyName"));
    displayName = trim(given + " " + family);
  }
  return displayName;
}
// Applies create, replace and patch field writes to a user. Caller holds
// g_dbMutex. Returns "" or a plain error; status set on error.
static std::string applyScimUserFieldsLocked(User& user, const Json& body,
                                             bool isCreate, int& status) {
  status = 400;
  Json scimData = scimUserDataLocked(user.id);
  bool scimDataChanged = false;
  // SCIM must never take over an admin or the owner. Check before any
  // field mutates, so a refused replace leaves the account untouched.
  // Same-value fields are fine.
  if (!isCreate && isAdminOrAbove(user)) {
    const Json* passwordField = body.find("password");
    if (passwordField && passwordField->type == Json::Str &&
        !passwordField->str.empty()) {
      status = 403;
      return "Admin passwords cannot be set over SCIM.";
    }
    if (body.find("emails")) {
      std::string email = scimEmailFrom(body);
      if (toLower(email) != toLower(user.email)) {
        status = 403;
        return "Admin email cannot be changed over SCIM.";
      }
    }
    const Json* userNameField = body.find("userName");
    if (userNameField && userNameField->type == Json::Str) {
      std::string userName = trim(userNameField->str);
      std::string candidate = sanitizeSsoUsername(
          userName.find('@') != std::string::npos
              ? userName.substr(0, userName.find('@')) : userName);
      std::string stored = scimData.getStr("userName");
      if (candidate != user.username && userName != stored) {
        status = 403;
        return "Admin userName cannot be changed over SCIM.";
      }
    }
    const Json* activeField = body.find("active");
    if (activeField) {
      bool active = true;
      if (activeField->type == Json::Bool) active = activeField->b;
      else if (activeField->type == Json::Str)
        active = toLower(activeField->str) != "false";
      if (!active) {
        status = 403;
        return "Admins cannot be deactivated over SCIM.";
      }
    }
  }
  const Json* userNameField = body.find("userName");
  if (userNameField) {
    if (userNameField->type != Json::Str ||
        trim(userNameField->str).empty() ||
        userNameField->str.size() > 120 ||
        hasControl(userNameField->str, false))
      return "userName is not valid.";
    std::string userName = trim(userNameField->str);
    scimData.set("userName", Json::string(userName));
    scimDataChanged = true;
    std::string candidate = sanitizeSsoUsername(
        userName.find('@') != std::string::npos
            ? userName.substr(0, userName.find('@')) : userName);
    if (isCreate || candidate != user.username) {
      if (!validUsername(candidate)) {
        if (isCreate) candidate = "user";
        else return "userName is not valid.";
      }
      std::string username = candidate;
      for (int attempt = 0; attempt < 100; attempt++) {
        bool taken = false;
        for (auto& other : g_db.users)
          if (other.id != user.id && other.username == username)
            taken = true;
        if (!taken) break;
        if (!isCreate) {
          status = 409;
          return "userName is already in use.";
        }
        std::string suffix = std::to_string(attempt + 2);
        std::string stem = candidate;
        if (stem.size() + suffix.size() > 24)
          stem = stem.substr(0, 24 - suffix.size());
        username = stem + suffix;
      }
      user.username = username;
    }
    if (user.email.empty() && validEmail(userName) &&
        userName.find('@') != std::string::npos)
      user.email = userName;
  }
  if (body.find("displayName") || body.find("name")) {
    std::string displayName = scimDisplayNameFrom(body);
    if (!displayName.empty()) {
      if (!validDisplayName(displayName)) return "displayName is not valid.";
      user.displayName = displayName;
    }
  }
  if (body.find("emails")) {
    std::string email = scimEmailFrom(body);
    if (!email.empty() && !validEmail(email)) return "Email is not valid.";
    if (!email.empty()) {
      for (auto& other : g_db.users) {
        if (other.id != user.id && !other.bot && !other.email.empty() &&
            toLower(other.email) == toLower(email)) {
          status = 409;
          return "Email is already in use.";
        }
      }
    }
    user.email = email;
  }
  const Json* externalIdField = body.find("externalId");
  if (externalIdField) {
    if (externalIdField->type != Json::Str ||
        externalIdField->str.size() > 200 ||
        hasControl(externalIdField->str, false))
      return "externalId is not valid.";
    std::string externalId = trim(externalIdField->str);
    if (!externalId.empty()) {
      for (auto& extra : g_db.extras) {
        if (extra.kind != "scim_user" || extra.ownerId == user.id) continue;
        Json other;
        if (extraData(extra, other) &&
            other.getStr("externalId") == externalId) {
          status = 409;
          return "externalId is already in use.";
        }
      }
    }
    scimData.set("externalId", Json::string(externalId));
    scimDataChanged = true;
  }
  const Json* activeField = body.find("active");
  if (activeField) {
    bool active = true;
    if (activeField->type == Json::Bool) active = activeField->b;
    else if (activeField->type == Json::Str)
      active = toLower(activeField->str) != "false";
    else return "active is not valid.";
    if (!active && isAdminOrAbove(user)) {
      status = 403;
      return "Admins cannot be deactivated over SCIM.";
    }
    user.banned = !active;
    if (!active) revokeUserAccessLocked(user.id);
  }
  const Json* passwordField = body.find("password");
  if (!isCreate && isAdminOrAbove(user) && passwordField &&
      passwordField->type == Json::Str && !passwordField->str.empty()) {
    status = 403;
    return "Admin passwords cannot be set over SCIM.";
  }
  if (passwordField && passwordField->type == Json::Str &&
      !passwordField->str.empty()) {
    if (!validPassword(passwordField->str))
      return "Password must be at least 8 characters.";
    std::string salt = randomBytes(16);
    user.saltHex = toHex(salt);
    user.hashHex = toHex(pbkdf2Sha256(passwordField->str, salt,
                                      PBKDF2_ITERATIONS, 32));
    user.iterations = PBKDF2_ITERATIONS;
    if (!isCreate) {
      // A provisioned password reset kills sessions, tokens, magic
      // links and the old authenticator.
      revokeUserCredentialsLocked(user.id, "", true);
    }
  }
  if (scimDataChanged)
    upsertExtraLocked("scim_user", user.id, "", user.id, scimData);
  return "";
}
// Reads member ids from a SCIM group body or patch value.
static bool scimMemberIdsFrom(const Json& value,
                              std::vector<std::string>& out) {
  const Json* members = nullptr;
  if (value.type == Json::Arr) members = &value;
  else if (value.type == Json::Obj) members = value.find("members");
  if (!members) return true;
  if (members->type != Json::Arr) return false;
  for (auto& member : members->arr) {
    if (member.type == Json::Str) out.push_back(member.str);
    else if (member.type == Json::Obj) {
      std::string id = member.getStr("value");
      if (id.empty()) return false;
      out.push_back(id);
    } else return false;
  }
  return true;
}
static Response handleScim(const Request& req) {
  if (!rateAllow("scim-ip:" + clientIp(req), 600, 60))
    return scimError(429, "Too many requests.");
  if (!scimAuthorized(req)) {
    audit("scim_auth_failed", req.ip, "");
    Response res = scimError(401, "A valid SCIM token is required.");
    res.headers.push_back({"WWW-Authenticate", "Bearer"});
    return res;
  }
  std::vector<std::string> parts = pathParts(req.path);
  // parts: scim, v2, Resource[, id]
  if (parts.size() < 3 || parts[0] != "scim" || parts[1] != "v2")
    return scimError(404, "Not found.");
  std::string resource = parts[2];
  std::string id = parts.size() >= 4 ? parts[3] : "";
  if (parts.size() > 4) return scimError(404, "Not found.");
  auto query = parseQuery(req.query);
  Json body;
  bool stateChanging = req.method != "GET" && req.method != "HEAD";
  if (stateChanging && !parseScimBody(req, body))
    return scimError(400, "Request body is not valid.", "invalidSyntax");

  if (resource == "ServiceProviderConfig" && req.method == "GET") {
    Json root = Json::object();
    Json schemas = Json::array();
    schemas.arr.push_back(Json::string(
        "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"));
    root.set("schemas", schemas);
    Json patch = Json::object();
    patch.set("supported", Json::boolean(true));
    root.set("patch", patch);
    Json bulk = Json::object();
    bulk.set("supported", Json::boolean(false));
    bulk.set("maxOperations", Json::number(0));
    bulk.set("maxPayloadSize", Json::number(0));
    root.set("bulk", bulk);
    Json filter = Json::object();
    filter.set("supported", Json::boolean(true));
    filter.set("maxResults", Json::number(200));
    root.set("filter", filter);
    Json changePassword = Json::object();
    changePassword.set("supported", Json::boolean(true));
    root.set("changePassword", changePassword);
    Json sort = Json::object();
    sort.set("supported", Json::boolean(false));
    root.set("sort", sort);
    Json etag = Json::object();
    etag.set("supported", Json::boolean(false));
    root.set("etag", etag);
    Json schemes = Json::array();
    Json scheme = Json::object();
    scheme.set("type", Json::string("oauthbearertoken"));
    scheme.set("name", Json::string("OAuth Bearer Token"));
    scheme.set("description",
               Json::string("Bearer token made by a Hacko admin."));
    schemes.arr.push_back(scheme);
    root.set("authenticationSchemes", schemes);
    Json meta = Json::object();
    meta.set("resourceType", Json::string("ServiceProviderConfig"));
    meta.set("location", Json::string("/scim/v2/ServiceProviderConfig"));
    root.set("meta", meta);
    return scimResponse(200, root);
  }
  if (resource == "ResourceTypes" && req.method == "GET") {
    Json resources = Json::array();
    for (const char* name : {"User", "Group"}) {
      Json entry = Json::object();
      Json schemas = Json::array();
      schemas.arr.push_back(Json::string(
          "urn:ietf:params:scim:schemas:core:2.0:ResourceType"));
      entry.set("schemas", schemas);
      entry.set("id", Json::string(name));
      entry.set("name", Json::string(name));
      entry.set("endpoint", Json::string(std::string("/scim/v2/") + name + "s"));
      entry.set("schema", Json::string(
          std::string("urn:ietf:params:scim:schemas:core:2.0:") + name));
      Json meta = Json::object();
      meta.set("resourceType", Json::string("ResourceType"));
      meta.set("location",
               Json::string(std::string("/scim/v2/ResourceTypes/") + name));
      entry.set("meta", meta);
      if (id.empty() || id == name) resources.arr.push_back(entry);
    }
    if (!id.empty()) {
      if (resources.arr.empty()) return scimError(404, "Not found.");
      return scimResponse(200, resources.arr[0]);
    }
    return scimResponse(200, scimListResponse(
        resources, static_cast<long long>(resources.arr.size()), 1));
  }
  if (resource == "Schemas" && req.method == "GET") {
    Json resources = Json::array();
    auto schemaEntry = [&](const std::string& schemaId,
                           const std::string& name,
                           const std::vector<std::string>& attrs) {
      Json entry = Json::object();
      Json schemas = Json::array();
      schemas.arr.push_back(
          Json::string("urn:ietf:params:scim:schemas:core:2.0:Schema"));
      entry.set("schemas", schemas);
      entry.set("id", Json::string(schemaId));
      entry.set("name", Json::string(name));
      Json attributes = Json::array();
      for (auto& attr : attrs) {
        Json attribute = Json::object();
        attribute.set("name", Json::string(attr));
        attribute.set("type", Json::string(
            attr == "active" ? "boolean"
            : (attr == "emails" || attr == "members" || attr == "groups")
                ? "complex" : "string"));
        attribute.set("multiValued", Json::boolean(
            attr == "emails" || attr == "members" || attr == "groups"));
        attribute.set("required", Json::boolean(
            attr == "userName" || attr == "displayName"));
        attribute.set("caseExact", Json::boolean(false));
        attribute.set("mutability", Json::string(
            attr == "id" ? "readOnly" : "readWrite"));
        attribute.set("returned", Json::string("default"));
        attribute.set("uniqueness", Json::string(
            attr == "userName" ? "server" : "none"));
        attributes.arr.push_back(attribute);
      }
      entry.set("attributes", attributes);
      Json meta = Json::object();
      meta.set("resourceType", Json::string("Schema"));
      meta.set("location", Json::string("/scim/v2/Schemas/" + schemaId));
      entry.set("meta", meta);
      return entry;
    };
    Json userSchema = schemaEntry(SCIM_USER_SCHEMA, "User",
        {"id", "externalId", "userName", "displayName", "name", "active",
         "emails", "groups", "password"});
    Json groupSchema = schemaEntry(SCIM_GROUP_SCHEMA, "Group",
        {"id", "externalId", "displayName", "members"});
    if (id == SCIM_USER_SCHEMA) return scimResponse(200, userSchema);
    if (id == SCIM_GROUP_SCHEMA) return scimResponse(200, groupSchema);
    if (!id.empty()) return scimError(404, "Not found.");
    resources.arr.push_back(userSchema);
    resources.arr.push_back(groupSchema);
    return scimResponse(200, scimListResponse(resources, 2, 1));
  }

  if (resource == "Users") {
    if (id.empty() && req.method == "GET") {
      ScimFilter filter = parseScimFilter(
          query.count("filter") ? query["filter"] : "");
      if (!filter.valid)
        return scimError(400, "Filter is not supported.", "invalidFilter");
      long long startIndex = 1, count = 100;
      scimPagination(query, startIndex, count);
      std::lock_guard<std::mutex> lock(g_dbMutex);
      std::vector<const User*> matched;
      for (auto& user : g_db.users) {
        if (user.bot) continue;
        if (filter.present) {
          Json data = scimUserDataLocked(user.id);
          std::string userName = data.getStr("userName");
          if (userName.empty()) userName = user.username;
          bool ok = false;
          if (filter.attr == "username")
            ok = toLower(userName) == toLower(filter.value) ||
                 user.username == toLower(filter.value);
          else if (filter.attr == "displayname")
            ok = toLower(user.displayName) == toLower(filter.value);
          else if (filter.attr == "externalid")
            ok = data.getStr("externalId") == filter.value;
          else if (filter.attr == "active")
            ok = (!user.banned) == (filter.value == "true");
          else if (filter.attr == "emails.value" || filter.attr == "emails")
            ok = toLower(user.email) == toLower(filter.value);
          else if (filter.attr == "id")
            ok = user.id == filter.value;
          else
            return scimError(400, "Filter is not supported.",
                             "invalidFilter");
          if (!ok) continue;
        }
        matched.push_back(&user);
      }
      Json resources = Json::array();
      for (long long i = startIndex - 1;
           i < static_cast<long long>(matched.size()) &&
           static_cast<long long>(resources.arr.size()) < count; i++)
        resources.arr.push_back(
            scimUserJsonLocked(*matched[static_cast<size_t>(i)]));
      return scimResponse(200, scimListResponse(
          resources, static_cast<long long>(matched.size()), startIndex));
    }
    if (id.empty() && req.method == "POST") {
      if (trim(body.getStr("userName")).empty())
        return scimError(400, "userName is required.", "invalidValue");
      Json created;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        // Duplicate check on the stored userName and username.
        std::string userName = trim(body.getStr("userName"));
        for (auto& other : g_db.users) {
          if (other.bot) continue;
          Json data = scimUserDataLocked(other.id);
          std::string otherName = data.getStr("userName");
          if (toLower(otherName) == toLower(userName) ||
              other.username == toLower(userName))
            return scimError(409, "userName is already in use.",
                             "uniqueness");
        }
        User user;
        user.id = makeId("u");
        user.created = nowMs();
        user.lastSeen = 0;
        std::string salt = randomBytes(16);
        user.saltHex = toHex(salt);
        user.hashHex = toHex(pbkdf2Sha256(randomHex(32), salt,
                                          PBKDF2_ITERATIONS, 32));
        user.iterations = PBKDF2_ITERATIONS;
        bool anyReal = false;
        for (auto& other : g_db.users) if (!other.bot) anyReal = true;
        user.role = anyReal ? "member" : "owner";
        syncAdminFlag(user);
        g_db.users.push_back(user);
        User& stored = g_db.users.back();
        int status = 400;
        std::string error = applyScimUserFieldsLocked(stored, body, true,
                                                      status);
        if (!error.empty()) {
          std::string newId = stored.id;
          g_db.extras.erase(std::remove_if(
              g_db.extras.begin(), g_db.extras.end(),
              [&](const Extra& e) { return e.ownerId == newId; }),
              g_db.extras.end());
          g_db.users.erase(std::remove_if(
              g_db.users.begin(), g_db.users.end(),
              [&](const User& u) { return u.id == newId; }),
              g_db.users.end());
          return scimError(status, error,
                           status == 409 ? "uniqueness" : "invalidValue");
        }
        if (stored.displayName.empty())
          stored.displayName = stored.username;
        saveDbLocked();
        created = scimUserJsonLocked(stored);
      }
      audit("scim_user_created", req.ip, created.getStr("userName"));
      Response res = scimResponse(201, created);
      res.headers.push_back(
          {"Location", "/scim/v2/Users/" + created.getStr("id")});
      return res;
    }
    if (!id.empty() && req.method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const User* user = findUserLocked(id);
      if (!user || user->bot) return scimError(404, "User not found.");
      return scimResponse(200, scimUserJsonLocked(*user));
    }
    if (!id.empty() && (req.method == "PUT" || req.method == "PATCH")) {
      Json updated;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        User* user = findUserMutLocked(id);
        if (!user || user->bot) return scimError(404, "User not found.");
        User backup = *user;
        std::vector<Extra> extrasBackup = g_db.extras;
        std::map<std::string, Session> sessionsBackup = g_db.sessions;
        std::string error;
        int status = 400;
        if (req.method == "PUT") {
          error = applyScimUserFieldsLocked(*user, body, false, status);
        } else {
          const Json* ops = body.find("Operations");
          if (!ops) ops = body.find("operations");
          if (!ops || ops->type != Json::Arr || ops->arr.empty()) {
            error = "Operations are required.";
          } else {
            for (auto& opEntry : ops->arr) {
              if (!error.empty()) break;
              if (opEntry.type != Json::Obj) {
                error = "Operation is not valid.";
                break;
              }
              std::string op = toLower(opEntry.getStr("op"));
              std::string path = trim(opEntry.getStr("path"));
              const Json* value = opEntry.find("value");
              if (op != "add" && op != "replace" && op != "remove") {
                error = "Operation is not supported.";
                break;
              }
              if (path.empty()) {
                if (!value || value->type != Json::Obj) {
                  error = "Operation value is not valid.";
                  break;
                }
                if (op == "remove") {
                  error = "Remove needs a path.";
                  break;
                }
                error = applyScimUserFieldsLocked(*user, *value, false,
                                                  status);
                continue;
              }
              std::string attr = toLower(path);
              size_t colon = attr.rfind(':');
              if (colon != std::string::npos &&
                  attr.find("urn:") == 0)
                attr = attr.substr(colon + 1);
              Json fields = Json::object();
              if (attr == "active") {
                if (op == "remove") fields.set("active", Json::boolean(true));
                else if (value) fields.set("active", *value);
              } else if (attr == "displayname") {
                fields.set("displayName",
                           op == "remove" ? Json::string(user->username)
                                          : (value ? *value : Json()));
              } else if (attr == "username") {
                if (op == "remove") { error = "userName cannot be removed."; break; }
                if (value) fields.set("userName", *value);
              } else if (attr == "externalid") {
                fields.set("externalId",
                           op == "remove" ? Json::string("")
                                          : (value ? *value : Json()));
              } else if (attr == "emails" || attr.rfind("emails[", 0) == 0 ||
                         attr == "emails.value") {
                if (op == "remove") {
                  Json emails = Json::array();
                  fields.set("emails", emails);
                } else if (value && value->type == Json::Arr) {
                  fields.set("emails", *value);
                } else if (value && value->type == Json::Str) {
                  Json email = Json::object();
                  email.set("value", *value);
                  email.set("primary", Json::boolean(true));
                  Json emails = Json::array();
                  emails.arr.push_back(email);
                  fields.set("emails", emails);
                } else if (value && value->type == Json::Obj) {
                  Json emails = Json::array();
                  emails.arr.push_back(*value);
                  fields.set("emails", emails);
                } else {
                  error = "emails value is not valid.";
                  break;
                }
              } else if (attr == "name.formatted" || attr == "name") {
                if (value && value->type == Json::Str)
                  fields.set("displayName", *value);
                else if (value && value->type == Json::Obj)
                  fields.set("name", *value);
                else { error = "name value is not valid."; break; }
              } else if (attr == "password") {
                if (value) fields.set("password", *value);
              } else {
                error = "Path is not supported: " + path;
                break;
              }
              if (!fields.obj.empty())
                error = applyScimUserFieldsLocked(*user, fields, false,
                                                  status);
            }
          }
        }
        if (!error.empty()) {
          *user = backup;
          g_db.extras = extrasBackup;
          g_db.sessions = sessionsBackup;
          return scimError(status, error,
                           status == 409 ? "uniqueness" : "invalidValue");
        }
        saveDbLocked();
        updated = scimUserJsonLocked(*user);
      }
      audit("scim_user_updated", req.ip, updated.getStr("userName"));
      return scimResponse(200, updated);
    }
    if (!id.empty() && req.method == "DELETE") {
      std::string username;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        const User* user = findUserLocked(id);
        if (!user || user->bot) return scimError(404, "User not found.");
        if (isAdminOrAbove(*user))
          return scimError(403, "Admins cannot be deleted over SCIM.");
        username = user->username;
        deleteUserLocked(id, false);
        saveDbLocked();
      }
      audit("scim_user_deleted", req.ip, username);
      Response res;
      res.status = 204;
      res.contentType = "application/scim+json; charset=utf-8";
      return res;
    }
    return scimError(405, "Method not allowed.");
  }

  if (resource == "Groups") {
    if (id.empty() && req.method == "GET") {
      ScimFilter filter = parseScimFilter(
          query.count("filter") ? query["filter"] : "");
      if (!filter.valid)
        return scimError(400, "Filter is not supported.", "invalidFilter");
      long long startIndex = 1, count = 100;
      scimPagination(query, startIndex, count);
      std::lock_guard<std::mutex> lock(g_dbMutex);
      std::vector<const Extra*> matched;
      for (auto& extra : g_db.extras) {
        if (extra.kind != "scim_group") continue;
        if (filter.present) {
          Json data;
          extraData(extra, data);
          bool ok = false;
          if (filter.attr == "displayname")
            ok = toLower(data.getStr("displayName")) ==
                 toLower(filter.value);
          else if (filter.attr == "externalid")
            ok = data.getStr("externalId") == filter.value;
          else if (filter.attr == "id")
            ok = extra.id == filter.value;
          else
            return scimError(400, "Filter is not supported.",
                             "invalidFilter");
          if (!ok) continue;
        }
        matched.push_back(&extra);
      }
      Json resources = Json::array();
      for (long long i = startIndex - 1;
           i < static_cast<long long>(matched.size()) &&
           static_cast<long long>(resources.arr.size()) < count; i++)
        resources.arr.push_back(
            scimGroupJsonLocked(*matched[static_cast<size_t>(i)]));
      return scimResponse(200, scimListResponse(
          resources, static_cast<long long>(matched.size()), startIndex));
    }
    if (id.empty() && req.method == "POST") {
      std::string displayName = trim(body.getStr("displayName"));
      if (displayName.empty() || displayName.size() > 80 ||
          hasControl(displayName, false) || !validUtf8(displayName))
        return scimError(400, "displayName is required.", "invalidValue");
      std::vector<std::string> memberIds;
      if (!scimMemberIdsFrom(body, memberIds))
        return scimError(400, "members is not valid.", "invalidValue");
      Json created;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        for (auto& extra : g_db.extras) {
          if (extra.kind != "scim_group") continue;
          Json data;
          if (extraData(extra, data) &&
              toLower(data.getStr("displayName")) == toLower(displayName))
            return scimError(409, "displayName is already in use.",
                             "uniqueness");
        }
        Json members = Json::array();
        for (auto& memberId : memberIds) {
          const User* user = findUserLocked(memberId);
          if (!user || user->bot)
            return scimError(400, "Member not found: " + memberId,
                             "invalidValue");
          bool seen = false;
          for (auto& existing : members.arr)
            if (existing.str == memberId) seen = true;
          if (!seen) members.arr.push_back(Json::string(memberId));
        }
        Json data = Json::object();
        data.set("displayName", Json::string(displayName));
        data.set("externalId", Json::string(trim(body.getStr("externalId"))));
        data.set("members", members);
        Extra extra;
        extra.id = makeId("g");
        extra.kind = "scim_group";
        extra.ownerId = "u_hacko";
        extra.targetId = extra.id;
        extra.dataJson = jsonStringify(data);
        extra.created = extra.updated = nowMs();
        g_db.extras.push_back(extra);
        syncScimUserGroupLocked(g_db.extras.back());
        saveDbLocked();
        created = scimGroupJsonLocked(g_db.extras.back());
        // extras may have grown in sync; find the group again by id.
        for (auto& item : g_db.extras)
          if (item.id == extra.id) created = scimGroupJsonLocked(item);
      }
      audit("scim_group_created", req.ip, displayName);
      Response res = scimResponse(201, created);
      res.headers.push_back(
          {"Location", "/scim/v2/Groups/" + created.getStr("id")});
      return res;
    }
    if (!id.empty() && req.method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      for (auto& extra : g_db.extras)
        if (extra.kind == "scim_group" && extra.id == id)
          return scimResponse(200, scimGroupJsonLocked(extra));
      return scimError(404, "Group not found.");
    }
    if (!id.empty() && (req.method == "PUT" || req.method == "PATCH")) {
      Json updated;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Extra* group = nullptr;
        for (auto& extra : g_db.extras)
          if (extra.kind == "scim_group" && extra.id == id) group = &extra;
        if (!group) return scimError(404, "Group not found.");
        Json data;
        extraData(*group, data);
        std::string error;
        auto setMembers = [&](const std::vector<std::string>& memberIds,
                              const std::string& mode) {
          std::vector<std::string> current;
          const Json* existing = data.find("members");
          if (existing && existing->type == Json::Arr)
            for (auto& member : existing->arr)
              if (member.type == Json::Str) current.push_back(member.str);
          std::vector<std::string> next;
          if (mode == "replace") {
            next = memberIds;
          } else if (mode == "add") {
            next = current;
            for (auto& memberId : memberIds)
              if (!containsId(next, memberId)) next.push_back(memberId);
          } else {  // remove
            for (auto& memberId : current)
              if (!containsId(memberIds, memberId)) next.push_back(memberId);
          }
          Json members = Json::array();
          for (auto& memberId : next) {
            const User* user = findUserLocked(memberId);
            if (!user || user->bot) {
              error = "Member not found: " + memberId;
              return;
            }
            if (!containsId(
                    [&] {
                      std::vector<std::string> ids;
                      for (auto& m : members.arr) ids.push_back(m.str);
                      return ids;
                    }(), memberId))
              members.arr.push_back(Json::string(memberId));
          }
          data.set("members", members);
        };
        if (req.method == "PUT") {
          std::string displayName = trim(body.getStr("displayName"));
          if (displayName.empty() || displayName.size() > 80 ||
              hasControl(displayName, false))
            return scimError(400, "displayName is required.",
                             "invalidValue");
          data.set("displayName", Json::string(displayName));
          if (body.find("externalId"))
            data.set("externalId",
                     Json::string(trim(body.getStr("externalId"))));
          std::vector<std::string> memberIds;
          if (!scimMemberIdsFrom(body, memberIds))
            return scimError(400, "members is not valid.", "invalidValue");
          setMembers(memberIds, "replace");
        } else {
          const Json* ops = body.find("Operations");
          if (!ops) ops = body.find("operations");
          if (!ops || ops->type != Json::Arr || ops->arr.empty())
            return scimError(400, "Operations are required.",
                             "invalidSyntax");
          for (auto& opEntry : ops->arr) {
            if (!error.empty()) break;
            if (opEntry.type != Json::Obj) {
              error = "Operation is not valid.";
              break;
            }
            std::string op = toLower(opEntry.getStr("op"));
            std::string path = trim(opEntry.getStr("path"));
            const Json* value = opEntry.find("value");
            if (op != "add" && op != "replace" && op != "remove") {
              error = "Operation is not supported.";
              break;
            }
            std::string attr = toLower(path);
            if (path.empty()) {
              if (!value || value->type != Json::Obj) {
                error = "Operation value is not valid.";
                break;
              }
              if (value->find("displayName"))
                data.set("displayName", Json::string(
                    trim(value->getStr("displayName"))));
              if (value->find("externalId"))
                data.set("externalId", Json::string(
                    trim(value->getStr("externalId"))));
              if (value->find("members")) {
                std::vector<std::string> memberIds;
                if (!scimMemberIdsFrom(*value, memberIds)) {
                  error = "members is not valid.";
                  break;
                }
                setMembers(memberIds, op == "add" ? "add" : "replace");
              }
            } else if (attr == "displayname") {
              if (op == "remove" || !value ||
                  value->type != Json::Str ||
                  trim(value->str).empty()) {
                error = "displayName is required.";
                break;
              }
              data.set("displayName", Json::string(trim(value->str)));
            } else if (attr == "externalid") {
              data.set("externalId", Json::string(
                  op == "remove" || !value ? "" : trim(value->str)));
            } else if (attr == "members" ||
                       attr.rfind("members[", 0) == 0) {
              std::vector<std::string> memberIds;
              // members[value eq "id"] remove form.
              size_t eqPos = path.find("eq");
              if (attr.rfind("members[", 0) == 0 &&
                  eqPos != std::string::npos) {
                size_t quote = path.find('"', eqPos);
                size_t quoteEnd = quote == std::string::npos
                    ? std::string::npos : path.find('"', quote + 1);
                if (quote == std::string::npos ||
                    quoteEnd == std::string::npos) {
                  error = "members path is not valid.";
                  break;
                }
                memberIds.push_back(
                    path.substr(quote + 1, quoteEnd - quote - 1));
              } else if (value) {
                if (!scimMemberIdsFrom(*value, memberIds)) {
                  error = "members is not valid.";
                  break;
                }
              }
              setMembers(memberIds,
                         op == "add" ? "add"
                         : op == "remove" ? "remove" : "replace");
            } else {
              error = "Path is not supported: " + path;
              break;
            }
          }
        }
        if (!error.empty())
          return scimError(400, error, "invalidValue");
        if (trim(data.getStr("displayName")).empty())
          return scimError(400, "displayName is required.", "invalidValue");
        for (auto& extra : g_db.extras) {
          if (extra.kind != "scim_group" || extra.id == id) continue;
          Json other;
          if (extraData(extra, other) &&
              toLower(other.getStr("displayName")) ==
                  toLower(data.getStr("displayName")))
            return scimError(409, "displayName is already in use.",
                             "uniqueness");
        }
        group->dataJson = jsonStringify(data);
        group->updated = nowMs();
        Extra groupCopy = *group;
        syncScimUserGroupLocked(groupCopy);
        saveDbLocked();
        for (auto& extra : g_db.extras)
          if (extra.kind == "scim_group" && extra.id == id)
            updated = scimGroupJsonLocked(extra);
      }
      audit("scim_group_updated", req.ip, updated.getStr("displayName"));
      return scimResponse(200, updated);
    }
    if (!id.empty() && req.method == "DELETE") {
      std::string displayName;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        bool found = false;
        for (auto& extra : g_db.extras) {
          if (extra.kind == "scim_group" && extra.id == id) {
            Json data;
            extraData(extra, data);
            displayName = data.getStr("displayName");
            found = true;
          }
        }
        if (!found) return scimError(404, "Group not found.");
        g_db.extras.erase(std::remove_if(
            g_db.extras.begin(), g_db.extras.end(),
            [&](const Extra& e) {
              return (e.kind == "scim_group" && e.id == id) ||
                     (e.kind == "user_group" && e.targetId == id);
            }), g_db.extras.end());
        saveDbLocked();
      }
      audit("scim_group_deleted", req.ip, displayName);
      Response res;
      res.status = 204;
      res.contentType = "application/scim+json; charset=utf-8";
      return res;
    }
    return scimError(405, "Method not allowed.");
  }
  return scimError(404, "Not found.");
}

static std::string uploadDirPath() {
  if (!g_uploadDir.empty()) return g_uploadDir;
  size_t slash = g_dataFile.rfind('/');
  if (slash == std::string::npos) return "uploads";
  if (slash == 0) return "/uploads";
  return g_dataFile.substr(0, slash) + "/uploads";
}
static bool ensureUploadDir() {
  std::string dir = uploadDirPath();
  if (mkdir(dir.c_str(), 0700) == 0) return true;
  struct stat st;
  return stat(dir.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}
static std::string mimeForExt(const std::string& ext) {
  if (ext == "png") return "image/png";
  if (ext == "jpg" || ext == "jpeg") return "image/jpeg";
  if (ext == "gif") return "image/gif";
  if (ext == "webp") return "image/webp";
  if (ext == "pdf") return "application/pdf";
  if (ext == "txt" || ext == "log") return "text/plain; charset=utf-8";
  if (ext == "md") return "text/markdown; charset=utf-8";
  if (ext == "csv") return "text/csv; charset=utf-8";
  if (ext == "json") return "application/json";
  if (ext == "zip") return "application/zip";
  if (ext == "mp3") return "audio/mpeg";
  if (ext == "webm") return "audio/webm";
  if (ext == "ogg") return "audio/ogg";
  if (ext == "m4a") return "audio/mp4";
  if (ext == "wav") return "audio/wav";
  if (ext == "mp4") return "video/mp4";
  return "application/octet-stream";
}
static bool isImageExt(const std::string& ext) {
  return ext == "png" || ext == "jpg" || ext == "jpeg" || ext == "gif" || ext == "webp";
}
// Sanitizes an upload name. Exactly one extension, from the allowlist.
static bool sanitizeUploadName(const std::string& raw, std::string& clean,
                               std::string& ext) {
  std::string name = raw;
  size_t slash = name.find_last_of("/\\");
  if (slash != std::string::npos) name = name.substr(slash + 1);
  name = trim(name);
  if (name.empty() || name.size() > 120 || hasControl(name, false) || !validUtf8(name))
    return false;
  size_t dot = name.rfind('.');
  if (dot == std::string::npos || dot == 0 || dot + 1 >= name.size()) return false;
  std::string base = name.substr(0, dot);
  if (base.find('.') != std::string::npos) return false;  // no double extensions
  ext = toLower(name.substr(dot + 1));
  static const char* allowed[] = {"png", "jpg", "jpeg", "gif", "webp", "pdf",
                                  "txt", "md", "zip", "mp3", "mp4", "csv",
                                  "json", "log", "webm", "ogg", "m4a", "wav"};
  bool ok = false;
  for (auto* a : allowed) if (ext == a) ok = true;
  if (!ok) return false;
  std::string cleanBase;
  for (char c : base) {
    bool keep = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == ' ' ||
                c == '(' || c == ')';
    cleanBase += keep ? c : '_';
  }
  cleanBase = trim(cleanBase);
  if (cleanBase.empty()) cleanBase = "file";
  clean = cleanBase + "." + ext;
  return true;
}
static bool base64Decode(const std::string& in, std::string& out) {
  if (in.empty() || in.size() % 4 != 0) return false;
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  out.clear();
  out.reserve(in.size() / 4 * 3);
  for (size_t i = 0; i < in.size(); i += 4) {
    bool last = i + 4 == in.size();
    int pad = 0;
    if (in[i + 3] == '=') pad++;
    if (in[i + 2] == '=') pad++;
    if (pad && !last) return false;
    int v[4];
    for (int j = 0; j < 4; j++) {
      if (j >= 4 - pad) { v[j] = 0; continue; }
      v[j] = val(in[i + j]);
      if (v[j] < 0) return false;
    }
    unsigned triple = (static_cast<unsigned>(v[0]) << 18) |
                      (static_cast<unsigned>(v[1]) << 12) |
                      (static_cast<unsigned>(v[2]) << 6) |
                      static_cast<unsigned>(v[3]);
    out += static_cast<char>((triple >> 16) & 0xff);
    if (pad < 2) out += static_cast<char>((triple >> 8) & 0xff);
    if (pad < 1) out += static_cast<char>(triple & 0xff);
    if (out.size() > MAX_UPLOAD_BYTES) return false;
  }
  return !out.empty();
}
static bool magicOk(const std::string& ext, const std::string& data) {
  auto starts = [&](const char* prefix, size_t n) {
    return data.size() >= n && data.compare(0, n, prefix, n) == 0;
  };
  if (ext == "png") return starts("\x89PNG\r\n\x1a\n", 8);
  if (ext == "jpg" || ext == "jpeg") return starts("\xff\xd8\xff", 3);
  if (ext == "gif") return starts("GIF87a", 6) || starts("GIF89a", 6);
  if (ext == "webp")
    return data.size() >= 12 && starts("RIFF", 4) && data.compare(8, 4, "WEBP") == 0;
  if (ext == "pdf") return starts("%PDF-", 5);
  if (ext == "zip")
    return starts("PK\x03\x04", 4) || starts("PK\x05\x06", 4) || starts("PK\x07\x08", 4);
  if (ext == "mp3")
    return starts("ID3", 3) ||
           (data.size() >= 2 && static_cast<unsigned char>(data[0]) == 0xff &&
            (static_cast<unsigned char>(data[1]) & 0xe0) == 0xe0);
  if (ext == "mp4" || ext == "m4a")
    return data.size() >= 8 && data.compare(4, 4, "ftyp") == 0;
  if (ext == "webm") return starts("\x1a\x45\xdf\xa3", 4);
  if (ext == "ogg") return starts("OggS", 4);
  if (ext == "wav")
    return data.size() >= 12 && starts("RIFF", 4) &&
           data.compare(8, 4, "WAVE") == 0;
  // Text types: no NUL bytes, valid UTF-8.
  if (data.find('\0') != std::string::npos || !validUtf8(data)) return false;
  if (ext == "json") {
    Json parsed;
    JsonParser parser(data);
    return parser.parse(parsed);
  }
  return true;
}
// Caller holds g_dbMutex.
static bool fileAccessLocked(const User& user, const FileMeta& file) {
  if (file.uploaderId == user.id) return true;
  for (auto& m : g_db.messages) {
    if (m.deleted) continue;
    for (auto& a : m.attachments)
      if (a.id == file.id && canAccessRoomLocked(user, m.room)) return true;
  }
  return false;
}
// Caller holds g_dbMutex. attachments: array of file ids (or {id} objects).
static bool resolveAttachmentsLocked(const User& user, const Json& body,
                                     std::vector<Attachment>& out,
                                     std::string& error) {
  out.clear();
  const Json* list = body.find("attachments");
  if (!list) return true;
  if (list->type != Json::Arr || list->arr.size() > 10) {
    error = "Attachments are not valid.";
    return false;
  }
  for (auto& item : list->arr) {
    std::string id;
    if (item.type == Json::Str) id = item.str;
    else if (item.type == Json::Obj) id = item.getStr("id");
    const FileMeta* file = nullptr;
    for (auto& f : g_db.files) if (f.id == id) file = &f;
    if (!file || !fileAccessLocked(user, *file)) {
      error = "Attachment not found.";
      return false;
    }
    Attachment a;
    a.id = file->id; a.name = file->name; a.size = file->size;
    a.type = file->type; a.url = "/api/files/" + file->id;
    size_t dot = file->name.rfind('.');
    a.image = dot != std::string::npos && isImageExt(toLower(file->name.substr(dot + 1)));
    out.push_back(a);
  }
  return true;
}
static Json fileJson(const FileMeta& f) {
  Json j = Json::object();
  j.set("id", Json::string(f.id));
  j.set("name", Json::string(f.name));
  j.set("size", Json::number(static_cast<double>(f.size)));
  j.set("type", Json::string(f.type));
  j.set("url", Json::string("/api/files/" + f.id));
  size_t dot = f.name.rfind('.');
  j.set("image", Json::boolean(
      dot != std::string::npos && isImageExt(toLower(f.name.substr(dot + 1)))));
  return j;
}
// Webhook post: no session or CSRF, token header only.
static Response handleWebhookPost(const Request& req, const std::string& webhookId) {
  if (!rateAllow("webhook-ip:" + clientIp(req), 120, 60) ||
      !rateAllow("webhook:" + webhookId, 60, 60))
    return errorResponse(429, "Slow down a bit.");
  std::string token = req.header("x-hacko-token");
  std::string authz = req.header("authorization");
  if (token.empty() && authz.rfind("Bearer ", 0) == 0) token = trim(authz.substr(7));
  Json body;
  if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
  std::string text = trim(body.getStr("text"));
  std::string username = trim(body.getStr("username"));
  if (text.empty()) return errorResponse(400, "Message is empty.");
  if (text.size() > MAX_MESSAGE_BYTES) return errorResponse(400, "Message is too long.");
  if (hasControl(text, true) || !validUtf8(text))
    return errorResponse(400, "Message contains invalid characters.");
  if (username.size() > 40 || hasControl(username, false) || !validUtf8(username))
    return errorResponse(400, "Username is not valid.");
  Json decorated;
  std::string room;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    const Webhook* hook = nullptr;
    for (auto& w : g_db.webhooks) if (w.id == webhookId) hook = &w;
    if (!hook) return errorResponse(404, "Webhook not found.");
    std::string givenHash = toHex(sha256(token));
    if (token.empty() || !constantTimeEqual(givenHash, hook->tokenHash)) {
      auditDetail("webhook_bad_token", "ip=" + req.ip + " webhook=" + webhookId);
      return errorResponse(401, "Bad webhook token.");
    }
    const Channel* channel = findChannelLocked(hook->channelId);
    if (!channel) return errorResponse(404, "Channel not found.");
    if (channel->archived) return errorResponse(403, "Channel is archived.");
    // A webhook dies with its creator: banned, deleted, or no
    // longer a member of the channel means it cannot post.
    const User* creator = findUserLocked(hook->createdBy);
    if (!creator || creator->bot || creator->banned ||
        !isChannelMemberLocked(*channel, creator->id))
      return errorResponse(403, "This webhook is disabled.");
    // Word filter, read-only, slow mode and channel posting rules
    // apply as if a plain member posted. Creator privileges do not
    // let a webhook bypass them.
    {
      User asMember = *creator;
      asMember.role = "member";
      asMember.admin = false;
      int blockStatus = 403;
      std::string blockReason =
          postBlockReasonLocked(asMember, hook->channelId, text,
                                blockStatus);
      if (!blockReason.empty())
        return errorResponse(blockStatus, blockReason);
      notePostedLocked(asMember, hook->channelId);
    }
    std::string displayName = username.empty() ? hook->name : username;
    {
      // No impersonating a real account, above all an admin or the
      // owner: a name that matches one is labelled as a bot.
      std::string wanted = toLower(displayName);
      bool impersonates = wanted == "admin" || wanted == "owner" ||
          wanted == "system" || wanted == "hacko" ||
          wanted == "moderator" || wanted == "mod";
      if (!impersonates) {
        for (auto& candidate : g_db.users) {
          if (candidate.bot) continue;
          if (wanted == toLower(candidate.username) ||
              (!candidate.displayName.empty() &&
               wanted == toLower(candidate.displayName))) {
            impersonates = true;
            break;
          }
        }
      }
      if (impersonates &&
          toLower(displayName).find("(bot)") == std::string::npos)
        displayName += " (bot)";
    }
    Message msg;
    msg.id = makeId("m"); msg.room = hook->channelId; msg.authorId = "u_hacko";
    msg.text = text; msg.ts = nowMs();
    msg.webhookName = displayName;
    room = msg.room;
    g_db.messages.push_back(msg);
    saveDbLocked();
    decorated = decorateMessageLocked(g_db.messages.back());
  }
  auditDetail("webhook_post", "ip=" + req.ip + " webhook=" + webhookId + " room=" + room);
  Json eventData = Json::object(); eventData.set("message", decorated);
  broadcastToRoom("message", eventData, room);
  Json root = Json::object(); root.set("message", decorated);
  return jsonResponse(201, root);
}
// Fires due reminders and delivers scheduled messages.
static void backgroundLoop() {
  while (true) {
    std::this_thread::sleep_for(std::chrono::milliseconds(250));
    struct DueReminder { Reminder reminder; };
    struct DueMessage { Json decorated; std::string room; Json parent; bool hasParent; };
    std::vector<DueReminder> dueReminders;
    std::vector<DueMessage> dueMessages;
    std::vector<GeneratedMsg> workflowMsgs;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      long long now = nowMs();
      bool changed = false;
      for (auto& r : g_db.reminders) {
        if (!r.done && r.fireAt <= now) {
          dueReminders.push_back({r});
          changed = true;
          if (r.repeatSec > 0) {
            do { r.fireAt += r.repeatSec * 1000; } while (r.fireAt <= now);
          } else {
            r.done = true;
          }
        }
      }
      std::vector<Scheduled> pending;
      for (auto& s : g_db.scheduled) {
        if (s.sendAt > now) { pending.push_back(s); continue; }
        changed = true;
        const User* author = findUserLocked(s.userId);
        int blockStatus = 403;
        bool blocked = author && !postBlockReasonLocked(
            *author, s.room, s.text, blockStatus).empty();
        if (!author || author->bot || blocked ||
            !canPostRoomLocked(*author, s.room)) {
          auditDetail("scheduled_dropped", "id=" + s.id + " room=" + s.room);
          continue;
        }
        Message msg;
        msg.id = makeId("m"); msg.room = s.room; msg.authorId = s.userId;
        msg.text = s.text; msg.ts = now; msg.parentId = s.parentId;
        msg.quoteId = s.quoteId;
        msg.attachments = s.attachments;
        if (s.repeatSec > 0) {
          Scheduled next = s;
          do { next.sendAt += next.repeatSec * 1000; } while (next.sendAt <= now);
          pending.push_back(next);
        }
        g_db.messages.push_back(msg);
        DueMessage due;
        due.decorated = decorateMessageLocked(g_db.messages.back());
        due.room = s.room;
        due.hasParent = !s.parentId.empty();
        if (due.hasParent) {
          for (auto& m : g_db.messages)
            if (m.id == s.parentId) due.parent = decorateMessageLocked(m);
        }
        dueMessages.push_back(due);
      }
      // Scheduled workflows, checked about once a second.
      static long long lastWorkflowCheck = 0;
      if (now - lastWorkflowCheck >= 1000) {
        lastWorkflowCheck = now;
        std::vector<Extra> dueWorkflows;
        for (auto& extra : g_db.extras) {
          if (extra.kind != "workflow") continue;
          Json data;
          if (!extraData(extra, data)) continue;
          if (data.getStr("triggerType", data.getStr("trigger")) != "schedule")
            continue;
          long long lastRun = data.getInt("lastRunAt");
          long long everySec = data.getInt("scheduleEverySec",
                                           data.getInt("everySec"));
          if (everySec >= 60) {
            if (lastRun <= 0) lastRun = extra.created;
            if (lastRun + everySec * 1000 <= now) dueWorkflows.push_back(extra);
            continue;
          }
          std::string at = trim(data.getStr("schedule"));
          if (at.size() == 5 && at[2] == ':') {
            int hh = std::atoi(at.substr(0, 2).c_str());
            int mm = std::atoi(at.substr(3, 2).c_str());
            std::time_t t = static_cast<std::time_t>(now / 1000);
            std::tm local{};
            localtime_r(&t, &local);
            if (local.tm_hour == hh && local.tm_min == mm &&
                now - lastRun > 60000)
              dueWorkflows.push_back(extra);
          }
        }
        for (auto& workflow : dueWorkflows) {
          // Stamp lastRunAt first so a failing workflow cannot hot loop.
          for (auto& extra : g_db.extras) {
            if (extra.id != workflow.id) continue;
            Json data;
            extraData(extra, data);
            data.set("lastRunAt", Json::number(static_cast<double>(now)));
            extra.dataJson = jsonStringify(data);
            extra.updated = now;
            workflow = extra;
            break;
          }
          changed = true;
          g_workflowLastRunAt[workflow.id] = now;
          const User* owner = findUserLocked(workflow.ownerId);
          if (!owner || owner->bot) continue;
          int ran = 0;
          std::string error;
          std::vector<GeneratedMsg> generated;
          if (runWorkflowStepsLocked(workflow, *owner, generated, ran, error))
            for (auto& msg : generated) workflowMsgs.push_back(msg);
        }
      }
      // Retention, checked every 30 seconds. Messages past the limit are
      // soft deleted (text and attachments cleared). File retention soft
      // deletes messages carrying attachments past the limit rather than
      // removing file records other messages may still reference.
      static long long lastRetentionCheck = 0;
      if (now - lastRetentionCheck >= 30000) {
        lastRetentionCheck = now;
        struct Policy { std::string room; double days; bool filesOnly; };
        std::vector<Policy> policies;
        for (auto& extra : g_db.extras) {
          bool global = extra.kind == "data_retention";
          bool channelPolicy = extra.kind == "retention_policy" ||
                               extra.kind == "channel_retention";
          bool filePolicy = extra.kind == "file_retention" ||
                            extra.kind == "file_restriction";
          if (!global && !channelPolicy && !filePolicy) continue;
          Json data;
          if (!extraData(extra, data)) continue;
          const Json* days = data.find("days");
          if (!days || days->type != Json::Num || days->num <= 0) continue;
          if (!global && extra.room.empty()) continue;
          policies.push_back({global ? std::string() : extra.room,
                              days->num, filePolicy});
        }
        int work = 0;
        for (auto& policy : policies) {
          long long cutoff =
              now - static_cast<long long>(policy.days * 24 * 3600 * 1000);
          for (auto& m : g_db.messages) {
            if (work >= 500) break;
            if (m.deleted || m.ts >= cutoff) continue;
            if (!policy.room.empty() && m.room != policy.room) continue;
            if (policy.filesOnly && m.attachments.empty()) continue;
            m.deleted = true;
            m.text.clear();
            m.editHistory.clear();
            m.attachments.clear();
            m.pinned = false;
            work++;
            changed = true;
          }
          if (work >= 500) break;
        }
      }
      if (changed) {
        g_db.scheduled = pending;
        // Keep the reminder list from growing forever.
        g_db.reminders.erase(
            std::remove_if(g_db.reminders.begin(), g_db.reminders.end(),
                           [now](const Reminder& r) {
                             return r.done && r.fireAt < now - 7LL * 24 * 3600 * 1000;
                           }),
            g_db.reminders.end());
        saveDbLocked();
      }
    }
    for (auto& due : dueReminders) {
      Json data = Json::object();
      data.set("reminder", reminderJson(due.reminder));
      std::vector<std::string> only{due.reminder.userId};
      broadcast("reminder", data, &only);
    }
    for (auto& msg : workflowMsgs) {
      Json data = Json::object(); data.set("message", msg.decorated);
      broadcastToRoom("message", data, msg.room);
    }
    for (auto& due : dueMessages) {
      Json data = Json::object(); data.set("message", due.decorated);
      broadcastToRoom("message", data, due.room);
      if (due.hasParent) {
        Json parentData = Json::object(); parentData.set("message", due.parent);
        broadcastToRoom("message_update", parentData, due.room);
      }
    }
  }
}

// Link unfurl for http and https. Resolves the host, refuses private,
// loopback and link-local addresses, connects to the checked address,
// verifies TLS certificates, and rechecks every redirect. The two
// HACKO_UNFURL_ALLOW flags exist for local tests only.
static std::string htmlEntityDecode(std::string s) {
  auto replaceAll = [&](const std::string& from, const std::string& to) {
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
      s.replace(pos, from.size(), to);
      pos += to.size();
    }
  };
  replaceAll("&amp;", "&"); replaceAll("&lt;", "<"); replaceAll("&gt;", ">");
  replaceAll("&quot;", "\""); replaceAll("&#39;", "'"); replaceAll("&apos;", "'");
  return s;
}
static std::string unfurlUrl(const std::string& url, std::string& title,
                             std::string& description,
                             std::string& finalUrl) {
  title.clear();
  description.clear();
  hc::Url parsed;
  if (!hc::parseUrl(trim(url), parsed)) return "That link is not valid.";
  hc::Options opts;
  const char* allowPrivate = std::getenv("HACKO_UNFURL_ALLOW_PRIVATE");
  opts.allowPrivate = allowPrivate && std::string(allowPrivate) == "1";
  // Standard ports only, redirect hops included. The private test
  // flag keeps local fixture servers on random ports working.
  opts.standardPortsOnly = !opts.allowPrivate;
  const char* insecure = std::getenv("HACKO_UNFURL_ALLOW_INSECURE_TLS");
  opts.verifyTls = !(insecure && std::string(insecure) == "1");
  opts.maxBodyBytes = 256 * 1024;
  opts.timeoutSec = 4;
  opts.maxRedirects = 3;
  hc::Result res = hc::request("GET", trim(url),
                               {{"Accept", "text/html"}}, "", opts);
  if (!res.error.empty()) return res.error;
  if (res.status != 200) return "That link could not be read.";
  finalUrl = res.finalUrl;
  const std::string& bodyText = res.body;
  std::string lower = toLower(bodyText);
  size_t titleStart = lower.find("<title");
  if (titleStart != std::string::npos) {
    size_t open = lower.find('>', titleStart);
    size_t closeTag = lower.find("</title>", open);
    if (open != std::string::npos && closeTag != std::string::npos &&
        closeTag > open)
      title = trim(htmlEntityDecode(
          bodyText.substr(open + 1, closeTag - open - 1)));
  }
  std::string ogTitle, ogDescription;
  size_t metaPos = 0;
  while ((metaPos = lower.find("<meta", metaPos)) != std::string::npos) {
    size_t end = lower.find('>', metaPos);
    if (end == std::string::npos) break;
    std::string tag = bodyText.substr(metaPos, end - metaPos);
    std::string tagLower = toLower(tag);
    std::string content;
    size_t contentPos = tagLower.find("content=");
    if (contentPos != std::string::npos) {
      size_t start = contentPos + 8;
      if (start < tag.size() && (tag[start] == '"' || tag[start] == '\'')) {
        char quote = tag[start++];
        size_t closeQuote = tag.find(quote, start);
        if (closeQuote != std::string::npos)
          content = trim(htmlEntityDecode(
              tag.substr(start, closeQuote - start)));
      }
    }
    if (!content.empty()) {
      if (tagLower.find("og:title") != std::string::npos && ogTitle.empty())
        ogTitle = content;
      else if (tagLower.find("og:description") != std::string::npos &&
               ogDescription.empty())
        ogDescription = content;
      else if (tagLower.find("description") != std::string::npos &&
               description.empty())
        description = content;
    }
    metaPos = end + 1;
  }
  if (title.empty()) title = ogTitle;
  if (description.empty()) description = ogDescription;
  if (title.size() > 300) title = title.substr(0, 300);
  if (description.size() > 500) description = description.substr(0, 500);
  if (!validUtf8(title)) title.clear();
  if (!validUtf8(description)) description.clear();
  return "";
}

// ---- Newer feature endpoints. Called from handleApi after auth and CSRF.
// Returns true when the route was handled.
static bool featErr(Response& out, int status, const std::string& message) {
  out = errorResponse(status, message);
  return true;
}
static bool parseFeatBody(const Request& req, Json& body) {
  return parseJsonBody(req, body);
}
static Json taskJson(const TaskItem& t) {
  Json j = Json::object();
  j.set("id", Json::string(t.id)); j.set("channelId", Json::string(t.channelId));
  j.set("title", Json::string(t.title));
  j.set("assigneeId", Json::string(t.assigneeId));
  j.set("dueAt", Json::number(static_cast<double>(t.dueAt)));
  j.set("done", Json::boolean(t.done));
  j.set("createdBy", Json::string(t.createdBy));
  j.set("created", Json::number(static_cast<double>(t.created)));
  return j;
}
static Json eventJson(const EventItem& e) {
  Json j = Json::object();
  j.set("id", Json::string(e.id)); j.set("channelId", Json::string(e.channelId));
  j.set("title", Json::string(e.title));
  j.set("startsAt", Json::number(static_cast<double>(e.startsAt)));
  j.set("description", Json::string(e.description));
  j.set("createdBy", Json::string(e.createdBy));
  j.set("created", Json::number(static_cast<double>(e.created)));
  Json rsvps = Json::object();
  for (auto& kv : e.rsvps) rsvps.set(kv.first, Json::string(kv.second));
  j.set("rsvps", rsvps);
  return j;
}
static Json bookmarkJson(const Bookmark& b) {
  Json j = Json::object();
  j.set("id", Json::string(b.id)); j.set("channelId", Json::string(b.channelId));
  j.set("label", Json::string(b.label)); j.set("url", Json::string(b.url));
  j.set("createdBy", Json::string(b.createdBy));
  j.set("created", Json::number(static_cast<double>(b.created)));
  return j;
}
static Json inviteJson(const Invite& i) {
  Json j = Json::object();
  j.set("code", Json::string(i.code));
  j.set("channelId", Json::string(i.channelId));
  j.set("orgId", Json::string(!i.orgId.empty()
      ? i.orgId : channelOrgIdLocked(i.channelId)));
  j.set("createdBy", Json::string(i.createdBy));
  j.set("maxUses", Json::number(static_cast<double>(i.maxUses)));
  j.set("uses", Json::number(static_cast<double>(i.uses)));
  j.set("expiresAt", Json::number(static_cast<double>(i.expiresAt)));
  j.set("created", Json::number(static_cast<double>(i.created)));
  j.set("url", Json::string("/invite/" + i.code));
  return j;
}
static bool checkPassword(const User& user, const std::string& password) {
  std::string salt, expected;
  if (!fromHex(user.saltHex, salt) || !fromHex(user.hashHex, expected))
    return false;
  std::string attempt = pbkdf2Sha256(password, salt, user.iterations, 32);
  return constantTimeEqual(attempt, expected);
}

// Extractive summary over a message list. Caller holds g_dbMutex.
// Returns summary lines plus decisions, questions and action items,
// each as plain strings and as objects with author and message id.
static Json summarizeMessagesLocked(const std::vector<const Message*>& input) {
  std::vector<const Message*> msgs = input;
  std::sort(msgs.begin(), msgs.end(),
            [](const Message* a, const Message* b) { return a->ts < b->ts; });
  if (msgs.size() > 200) msgs.erase(msgs.begin(), msgs.end() - 200);
  struct Sentence {
    std::string text, author, authorId, messageId, room, assignee, due;
    long long ts = 0;
    size_t order = 0;
    double score = 0;
    bool question = false, decision = false, action = false;
  };
  std::vector<Sentence> sentences;
  std::map<std::string, int> freq;
  std::vector<std::string> participants;
  static const char* stopwords[] = {
      "the", "and", "for", "that", "this", "with", "you", "are", "was",
      "were", "have", "has", "had", "will", "would", "can", "could",
      "should", "from", "they", "them", "then", "than", "but", "not",
      "all", "any", "our", "out", "who", "what", "when", "where", "why",
      "how", "its", "it", "is", "in", "on", "to", "of", "a", "an", "i",
      "we", "he", "she", "my", "your", "me", "do", "does", "did", "so",
      "if", "or", "as", "at", "be", "been", "just", "like", "get"};
  auto wordsOf = [](const std::string& text) {
    std::vector<std::string> words;
    std::string current;
    for (char c : toLower(text)) {
      if (c >= 'a' && c <= 'z') current += c;
      else {
        if (!current.empty()) words.push_back(current);
        current.clear();
      }
    }
    if (!current.empty()) words.push_back(current);
    return words;
  };
  auto isStop = [&](const std::string& word) {
    for (auto* stop : stopwords) if (word == stop) return true;
    return word.size() < 3;
  };
  size_t order = 0;
  for (auto* m : msgs) {
    const User* author = findUserLocked(m->authorId);
    std::string name = !m->webhookName.empty() ? m->webhookName
        : (author ? (author->displayName.empty() ? author->username
                                                 : author->displayName)
                  : "unknown");
    if (!containsId(participants, name)) participants.push_back(name);
    std::string current;
    auto flush = [&](char terminator) {
      std::string text = trim(current);
      current.clear();
      if (text.size() < 3) return;
      if (terminator && text.back() != terminator) text += terminator;
      Sentence sentence;
      sentence.text = text;
      sentence.author = name;
      sentence.authorId = m->authorId;
      sentence.messageId = m->id;
      sentence.room = m->room;
      sentence.ts = m->ts;
      sentence.order = order++;
      std::string lower = toLower(text);
      sentence.question = terminator == '?' ||
          lower.rfind("question:", 0) == 0;
      static const char* decisionWords[] = {
          "decided", "decision", "agreed", "agree to", "going with",
          "chosen", "approved", "plan is", "final call", "lets go with",
          "let's go with", "we will use", "settled on"};
      for (auto* word : decisionWords)
        if (lower.find(word) != std::string::npos) sentence.decision = true;
      static const char* actionWords[] = {
          "todo", "to do:", "action:", "action item", "i will", "i'll",
          "we will", "we'll", "need to", "needs to", "must ", "please ",
          "can you", "could you", "follow up", "follow-up", "[ ]",
          "assign", "deadline", "remember to", "make sure"};
      for (auto* word : actionWords)
        if (lower.find(word) != std::string::npos) sentence.action = true;
      // A question asking someone to do something is an action too.
      if (sentence.question &&
          (lower.find("can you") != std::string::npos ||
           lower.find("could you") != std::string::npos ||
           lower.find("please") != std::string::npos))
        sentence.action = true;
      // Assignee: first @mention, else the author for "I will" lines.
      size_t at = text.find('@');
      if (at != std::string::npos) {
        std::string handle;
        for (size_t i = at + 1; i < text.size(); i++) {
          char c = text[i];
          bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '_' || c == '.' ||
                    c == '-';
          if (!ok) break;
          handle += c;
        }
        if (!handle.empty()) sentence.assignee = toLower(handle);
      }
      if (sentence.assignee.empty() && sentence.action &&
          (lower.find("i will") != std::string::npos ||
           lower.find("i'll") != std::string::npos) && author)
        sentence.assignee = author->username;
      // Due hint: "by friday", "by tomorrow", "by 5pm" and similar.
      size_t byPos = lower.find(" by ");
      if (byPos != std::string::npos) {
        std::string rest = trim(text.substr(byPos + 4));
        std::string due;
        for (char c : rest) {
          if (c == ' ' || c == '.' || c == ',' || c == '?') break;
          due += c;
          if (due.size() >= 20) break;
        }
        static const char* dueWords[] = {
            "monday", "tuesday", "wednesday", "thursday", "friday",
            "saturday", "sunday", "tomorrow", "tonight", "today", "eod",
            "eow", "next"};
        std::string dueLower = toLower(due);
        for (auto* word : dueWords)
          if (dueLower == word) sentence.due = due;
        if (sentence.due.empty() && !due.empty() &&
            due[0] >= '0' && due[0] <= '9')
          sentence.due = due;
      }
      for (auto& word : wordsOf(text))
        if (!isStop(word)) freq[word]++;
      sentences.push_back(sentence);
    };
    for (char c : m->text) {
      if (c == '.' || c == '!' || c == '?') flush(c);
      else if (c == '\n') flush(0);
      else current += c;
    }
    flush(0);
  }
  for (auto& sentence : sentences) {
    auto words = wordsOf(sentence.text);
    double score = 0;
    int counted = 0;
    for (auto& word : words) {
      if (isStop(word)) continue;
      score += freq[word];
      counted++;
    }
    sentence.score = counted ? score / std::sqrt(counted) : 0;
    if (sentence.decision) sentence.score += 2;
    if (sentence.action) sentence.score += 1;
  }
  std::vector<Sentence> ranked = sentences;
  std::sort(ranked.begin(), ranked.end(),
            [](const Sentence& a, const Sentence& b) {
              return a.score > b.score;
            });
  if (ranked.size() > 5) ranked.resize(5);
  std::sort(ranked.begin(), ranked.end(),
            [](const Sentence& a, const Sentence& b) {
              return a.order < b.order;
            });
  auto sentenceJson = [](const Sentence& sentence) {
    Json j = Json::object();
    j.set("text", Json::string(sentence.text));
    j.set("author", Json::string(sentence.author));
    j.set("authorId", Json::string(sentence.authorId));
    j.set("messageId", Json::string(sentence.messageId));
    j.set("room", Json::string(sentence.room));
    j.set("ts", Json::number(static_cast<double>(sentence.ts)));
    if (!sentence.assignee.empty())
      j.set("assignee", Json::string(sentence.assignee));
    if (!sentence.due.empty()) j.set("due", Json::string(sentence.due));
    return j;
  };
  Json root = Json::object();
  Json summary = Json::array();
  std::vector<std::string> seenSummary;
  for (auto& sentence : ranked) {
    if (containsId(seenSummary, sentence.text)) continue;
    seenSummary.push_back(sentence.text);
    summary.arr.push_back(Json::string(sentence.text));
  }
  Json decisions = Json::array(), decisionItems = Json::array();
  Json questions = Json::array(), questionItems = Json::array();
  Json actions = Json::array(), actionItems = Json::array();
  std::vector<std::string> seenDecisions, seenQuestions, seenActions;
  for (auto& sentence : sentences) {
    if (sentence.decision && decisions.arr.size() < 10 &&
        !containsId(seenDecisions, sentence.text)) {
      seenDecisions.push_back(sentence.text);
      decisions.arr.push_back(Json::string(sentence.text));
      decisionItems.arr.push_back(sentenceJson(sentence));
    }
    if (sentence.question && questions.arr.size() < 10 &&
        !containsId(seenQuestions, sentence.text)) {
      seenQuestions.push_back(sentence.text);
      questions.arr.push_back(Json::string(sentence.text));
      questionItems.arr.push_back(sentenceJson(sentence));
    }
    if (sentence.action && actionItems.arr.size() < 20 &&
        !containsId(seenActions, sentence.text)) {
      seenActions.push_back(sentence.text);
      actions.arr.push_back(Json::string(sentence.text));
      actionItems.arr.push_back(sentenceJson(sentence));
    }
  }
  root.set("summary", summary);
  root.set("decisions", decisions);
  root.set("decisionItems", decisionItems);
  root.set("questions", questions);
  root.set("questionItems", questionItems);
  root.set("actions", actions);
  root.set("actionItems", actionItems);
  root.set("participants", strListJson(participants));
  root.set("messageCount", Json::number(static_cast<double>(msgs.size())));
  return root;
}

// ---- Admin SCIM tokens, OIDC config, key rotation, activity,
// checklist and collapsed state, sidebar sections and digest ----
// Called from handleFeatures after auth and CSRF. Returns true when the
// route was handled.
static bool handleRealFeatures(const Request& req, const AuthContext& auth,
                               const std::string& route,
                               const std::string& method,
                               const std::vector<std::string>& parts,
                               const std::map<std::string, std::string>& query,
                               const Json& body, Response& out) {
  const User& user = auth.user;
  Json okJson = Json::object();
  okJson.set("ok", Json::boolean(true));

  if (handleOAuthAdmin(req, auth, route, method, parts, body, out))
    return true;

  // Admin: SCIM token management. The plain token is shown once.
  if ((route == "/api/admin/scim" || route == "/api/admin/scim-token") && method == "GET") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    long long tokens = 0;
    for (auto& extra : g_db.extras)
      if (extra.kind == "scim_token") tokens++;
    Json root = Json::object();
    root.set("enabled", Json::boolean(tokens > 0));
    root.set("hasToken", Json::boolean(tokens > 0));
    root.set("baseUrl", Json::string("/scim/v2"));
    root.set("usersUrl", Json::string("/scim/v2/Users"));
    root.set("groupsUrl", Json::string("/scim/v2/Groups"));
    root.set("tokenCount", Json::number(static_cast<double>(tokens)));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/scim/tokens" && method == "GET") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json tokens = Json::array();
    for (auto& extra : g_db.extras) {
      if (extra.kind != "scim_token") continue;
      Json data;
      extraData(extra, data);
      Json entry = Json::object();
      entry.set("id", Json::string(extra.id));
      entry.set("label", Json::string(data.getStr("label")));
      entry.set("created", Json::number(static_cast<double>(extra.created)));
      entry.set("lastUsedAt",
                Json::number(static_cast<double>(data.getInt("lastUsedAt"))));
      tokens.arr.push_back(entry);
    }
    Json root = Json::object();
    root.set("tokens", tokens);
    out = jsonResponse(200, root);
    return true;
  }
  if ((route == "/api/admin/scim/tokens" || route == "/api/admin/scim-token") && method == "POST") {
    if (!isOwner(user))
      return featErr(out, 403, "Only the owner can do that.");
    std::string label = trim(body.getStr("label"));
    if (label.size() > 80 || hasControl(label, false) || !validUtf8(label))
      return featErr(out, 400, "Label is not valid.");
    std::string token = "hacko_scim_" + randomHex(24);
    Json root = Json::object();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      long long tokens = 0;
      for (auto& extra : g_db.extras)
        if (extra.kind == "scim_token") tokens++;
      if (tokens >= 20) return featErr(out, 400, "Too many SCIM tokens.");
      Json data = Json::object();
      data.set("label", Json::string(label));
      data.set("tokenHash", Json::string(toHex(sha256(token))));
      data.set("lastUsedAt", Json::number(0));
      Extra extra;
      extra.id = makeId("x");
      extra.kind = "scim_token";
      extra.ownerId = user.id;
      extra.targetId = extra.id;
      extra.dataJson = jsonStringify(data);
      extra.created = extra.updated = nowMs();
      g_db.extras.push_back(extra);
      saveDbLocked();
      root.set("id", Json::string(extra.id));
      root.set("label", Json::string(label));
      root.set("created", Json::number(static_cast<double>(extra.created)));
    }
    root.set("token", Json::string(token));
    root.set("baseUrl", Json::string("/scim/v2"));
    audit("scim_token_created", req.ip, user.username);
    out = jsonResponse(201, root);
    return true;
  }
  if (parts.size() == 5 && parts[0] == "api" && parts[1] == "admin" &&
      parts[2] == "scim" && parts[3] == "tokens" && method == "DELETE") {
    if (!isOwner(user))
      return featErr(out, 403, "Workspace owner only.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    size_t before = g_db.extras.size();
    g_db.extras.erase(std::remove_if(
        g_db.extras.begin(), g_db.extras.end(),
        [&](const Extra& e) {
          return e.kind == "scim_token" && e.id == parts[4];
        }), g_db.extras.end());
    if (g_db.extras.size() == before)
      return featErr(out, 404, "Token not found.");
    saveDbLocked();
    audit("scim_token_revoked", req.ip, user.username);
    out = jsonResponse(200, okJson);
    return true;
  }

  if (route == "/api/admin/scim-token" && method == "DELETE") {
    if (!isOwner(user))
      return featErr(out, 403, "Workspace owner only.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    g_db.extras.erase(std::remove_if(
        g_db.extras.begin(), g_db.extras.end(),
        [&](const Extra& e) { return e.kind == "scim_token"; }),
        g_db.extras.end());
    saveDbLocked();
    audit("scim_token_revoked", req.ip, user.username);
    out = jsonResponse(200, okJson);
    return true;
  }

  // Admin: OIDC config. The secret is never returned.
  if (route == "/api/admin/oidc" && method == "GET") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    OidcConfig config;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      config = loadOidcConfigLocked();
    }
    Json cfg = Json::object();
    cfg.set("enabled", Json::boolean(config.mode != "off" &&
        (config.mode == "builtin" || config.enabled)));
    cfg.set("mode", Json::string(config.mode));
    cfg.set("builtin", Json::boolean(config.mode == "builtin"));
    cfg.set("configured", Json::boolean(config.configured));
    cfg.set("issuer", Json::string(config.issuer));
    cfg.set("builtinIssuer", Json::string(oauthIssuer(req)));
    cfg.set("discoveryUrl", Json::string(
        oauthIssuer(req) + "/.well-known/openid-configuration"));
    cfg.set("clientId", Json::string(config.clientId));
    cfg.set("hasClientSecret", Json::boolean(config.hasSecret));
    cfg.set("secretSet", Json::boolean(config.hasSecret));
    cfg.set("redirectUri", Json::string(config.redirectUri));
    cfg.set("providerName", Json::string(
        config.providerName.empty() && config.mode == "builtin"
            ? "Hacko SSO" : config.providerName));
    cfg.set("label", Json::string(
        config.providerName.empty() && config.mode == "builtin"
            ? "Hacko SSO" : config.providerName));
    cfg.set("scopes", Json::string(config.scopes));
    cfg.set("startUrl", Json::string("/api/auth/oidc/start"));
    cfg.set("callbackPath", Json::string("/api/auth/oidc/callback"));
    cfg.set("callbackUrl", Json::string(oidcRedirectUri(req, config)));
    Json root = Json::object();
    if (isOwner(user)) {
      cfg.set("readOnly", Json::boolean(false));
      cfg.set("canEdit", Json::boolean(true));
      root.set("config", cfg);
      root.set("oidc", cfg);
      root.set("readOnly", Json::boolean(false));
      root.set("canEdit", Json::boolean(true));
    } else {
      // Non-owner admins see status only, never the client setup.
      Json status = Json::object();
      status.set("enabled", cfg.find("enabled")
          ? *cfg.find("enabled") : Json::boolean(false));
      status.set("mode", Json::string(config.mode));
      status.set("builtin", Json::boolean(config.mode == "builtin"));
      status.set("configured", Json::boolean(config.configured));
      status.set("issuer", Json::string(config.issuer));
      status.set("providerName", Json::string(
          config.providerName.empty() && config.mode == "builtin"
              ? "Hacko SSO" : config.providerName));
      status.set("label", Json::string(
          config.providerName.empty() && config.mode == "builtin"
              ? "Hacko SSO" : config.providerName));
      status.set("readOnly", Json::boolean(true));
      status.set("canEdit", Json::boolean(false));
      root.set("config", status);
      root.set("oidc", status);
      root.set("readOnly", Json::boolean(true));
      root.set("canEdit", Json::boolean(false));
    }
    root.set("configured", Json::boolean(config.configured));
    root.set("mode", Json::string(config.mode));
    root.set("enabled", Json::boolean(config.mode != "off" &&
        (config.mode == "builtin" || config.enabled)));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/oidc" &&
      (method == "PUT" || method == "PATCH" || method == "POST")) {
    if (!isOwner(user)) return featErr(out, 403, "Only the owner can do that.");
    if (!bodyFieldIs(body, "enabled", Json::Bool) ||
        !bodyFieldIs(body, "mode", Json::Str) ||
        !bodyFieldIs(body, "label", Json::Str) ||
        !bodyFieldIs(body, "issuer", Json::Str) ||
        !bodyFieldIs(body, "clientId", Json::Str) ||
        !bodyFieldIs(body, "clientSecret", Json::Str) ||
        !bodyFieldIs(body, "redirectUri", Json::Str) ||
        !bodyFieldIs(body, "providerName", Json::Str))
      return featErr(out, 400, "SSO config is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    OidcConfig current = loadOidcConfigLocked();
    OidcConfig next = current;
    if (body.find("enabled")) next.enabled = body.getBool("enabled");
    if (body.find("mode")) next.mode = toLower(trim(body.getStr("mode")));
    if (next.mode == "built-in" || next.mode == "built_in" ||
        next.mode == "internal" || next.mode == "hacko")
      next.mode = "builtin";
    if (next.mode != "builtin" && next.mode != "external" &&
        next.mode != "off")
      return featErr(out, 400, "SSO mode is not valid.");
    // Saving an outside provider without naming a mode means external.
    // That keeps older admin clients working.
    if (!body.find("mode") && body.find("issuer") &&
        !trim(body.getStr("issuer")).empty())
      next.mode = "external";
    if (next.mode == "builtin") next.enabled = true;
    if (next.mode == "off") next.enabled = false;
    if (body.find("issuer"))
      next.issuer = normalizeIssuer(body.getStr("issuer"));
    if (body.find("clientId")) next.clientId = trim(body.getStr("clientId"));
    if (body.find("redirectUri"))
      next.redirectUri = trim(body.getStr("redirectUri"));
    if (body.find("providerName"))
      next.providerName = trim(body.getStr("providerName"));
    if (body.find("label") && !trim(body.getStr("label")).empty())
      next.providerName = trim(body.getStr("label"));
    if (body.find("scopes")) {
      std::string scopes;
      const Json* field = body.find("scopes");
      if (field->type == Json::Str) scopes = trim(field->str);
      else if (field->type == Json::Arr) {
        for (auto& item : field->arr)
          if (item.type == Json::Str) {
            if (!scopes.empty()) scopes += " ";
            scopes += trim(item.str);
          }
      } else {
        return featErr(out, 400, "Scopes are not valid.");
      }
      if (scopes.empty() || scopes.size() > 200 ||
          hasControl(scopes, false) || !validUtf8(scopes))
        return featErr(out, 400, "Scopes are not valid.");
      for (char c : scopes) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == ' ' || c == '_' ||
                  c == '-' || c == '.' || c == ':';
        if (!ok) return featErr(out, 400, "Scopes are not valid.");
      }
      if (scopes.find("openid") == std::string::npos)
        scopes = "openid " + scopes;
      next.scopes = scopes;
    }
    std::string newSecret = body.getStr("clientSecret");
    bool secretGiven = body.find("clientSecret") && !newSecret.empty();
    if (next.clientId.size() > 200 || hasControl(next.clientId, false))
      return featErr(out, 400, "Client ID is not valid.");
    if (next.providerName.size() > 60 ||
        hasControl(next.providerName, false) ||
        !validUtf8(next.providerName))
      return featErr(out, 400, "Provider name is not valid.");
    if (newSecret.size() > 500 || hasControl(newSecret, false))
      return featErr(out, 400, "Client secret is not valid.");
    if (!next.redirectUri.empty()) {
      hc::Url redirect;
      if (!hc::parseUrl(next.redirectUri, redirect) ||
          (redirect.scheme != "https" &&
           !(redirect.scheme == "http" &&
             (oidcAllowHttp() || oidcLoopbackHost(redirect.host)))))
        return featErr(out, 400, "Redirect URL must use https.");
    }
    if (next.mode == "external" && !next.issuer.empty()) {
      std::string issuerError = validateOidcIssuer(next.issuer);
      if (!issuerError.empty()) return featErr(out, 400, issuerError);
    }
    if (next.mode == "external" && next.enabled) {
      if (next.issuer.empty())
        return featErr(out, 400, "Issuer URL is required.");
      if (next.clientId.empty())
        return featErr(out, 400, "Client ID is required.");
    }
    Json data = Json::object();
    data.set("mode", Json::string(next.mode));
    data.set("enabled", Json::boolean(next.enabled));
    data.set("issuer", Json::string(next.issuer));
    data.set("clientId", Json::string(next.clientId));
    data.set("redirectUri", Json::string(next.redirectUri));
    data.set("providerName", Json::string(next.providerName));
    data.set("scopes", Json::string(next.scopes));
    if (secretGiven) {
      data.set("clientSecretEnc",
               Json::string(encryptField(newSecret)));
    } else if (current.hasSecret) {
      Extra* existing = findExtraByKindLocked("oidc_config");
      Json existingData;
      if (existing && extraData(*existing, existingData))
        data.set("clientSecretEnc",
                 Json::string(existingData.getStr("clientSecretEnc")));
    }
    upsertExtraLocked("oidc_config", "u_hacko", "", "oidc_config", data);
    if (next.mode == "builtin") oauthEnsureProviderLocked();
    saveDbLocked();
    audit("oidc_config_saved", req.ip, user.username);
    Json cfg = Json::object();
    cfg.set("enabled", Json::boolean(next.mode != "off" &&
        (next.mode == "builtin" || next.enabled)));
    cfg.set("mode", Json::string(next.mode));
    cfg.set("builtin", Json::boolean(next.mode == "builtin"));
    cfg.set("builtinIssuer", Json::string(oauthIssuer(req)));
    cfg.set("discoveryUrl", Json::string(
        oauthIssuer(req) + "/.well-known/openid-configuration"));
    cfg.set("issuer", Json::string(next.issuer));
    cfg.set("clientId", Json::string(next.clientId));
    cfg.set("hasClientSecret",
            Json::boolean(secretGiven || current.hasSecret));
    cfg.set("redirectUri", Json::string(next.redirectUri));
    cfg.set("providerName", Json::string(next.providerName));
    cfg.set("scopes", Json::string(next.scopes));
    cfg.set("readOnly", Json::boolean(false));
    cfg.set("canEdit", Json::boolean(true));
    cfg.set("startUrl", Json::string("/api/auth/oidc/start"));
    cfg.set("callbackPath", Json::string("/api/auth/oidc/callback"));
    cfg.set("callbackUrl", Json::string(oidcRedirectUri(req, next)));
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("config", cfg);
    root.set("oidc", cfg);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/oidc" && method == "DELETE") {
    if (!isOwner(user)) return featErr(out, 403, "Only the owner can do that.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    g_db.extras.erase(std::remove_if(
        g_db.extras.begin(), g_db.extras.end(),
        [](const Extra& e) { return e.kind == "oidc_config"; }),
        g_db.extras.end());
    oauthEnsureProviderLocked();
    saveDbLocked();
    audit("oidc_config_deleted", req.ip, user.username);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("mode", Json::string("builtin"));
    root.set("enabled", Json::boolean(true));
    out = jsonResponse(200, root);
    return true;
  }

  // Admin: encryption key info and master key rotation.
  if (route == "/api/admin/ekm" && method == "GET") {
    if (!isOwner(user))
      return featErr(out, 403, "Workspace owner only.");
    Json root = Json::object();
    root.set("envelope", Json::boolean(true));
    root.set("algorithm", Json::string("AES-256-GCM"));
    root.set("keyVersion", Json::number(static_cast<double>(g_keyVersion)));
    root.set("version", Json::number(static_cast<double>(g_keyVersion)));
    root.set("keySource", Json::string(g_keySource));
    out = jsonResponse(200, root);
    return true;
  }
  if ((route == "/api/admin/ekm/rotate" ||
       route == "/api/admin/keys/rotate" ||
       route == "/api/admin/key-rotation") && method == "POST") {
    if (!isOwner(user))
      return featErr(out, 403, "Workspace owner only.");
    std::string rawKey = body.getStr("newMasterKey");
    if (rawKey.empty()) rawKey = body.getStr("newKey");
    if (rawKey.empty()) rawKey = body.getStr("key");
    std::string newMaster;
    if (!parseEncKey(rawKey, newMaster))
      return featErr(out, 400,
          "New key is not valid. Use 64 hex characters or base64 for "
          "32 random bytes.");
    if (constantTimeEqual(newMaster, g_masterKey))
      return featErr(out, 400, "New key is the same as the current key.");
    Json root = Json::object();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      std::string oldMaster = g_masterKey;
      std::string oldWrapped = g_wrappedDataKey;
      long long oldVersion = g_keyVersion;
      bool keyFileUpdated = false;
      if (g_keySource == "file") {
        if (!writeMasterKeyFile(newMaster))
          return featErr(out, 500, "Could not update the key file.");
        keyFileUpdated = true;
      }
      g_masterKey = newMaster;
      g_wrappedDataKey = encryptFieldWith(newMaster, g_encKey);
      g_keyVersion = oldVersion + 1;
      if (!saveDbLocked()) {
        g_masterKey = oldMaster;
        g_wrappedDataKey = oldWrapped;
        g_keyVersion = oldVersion;
        if (keyFileUpdated) writeMasterKeyFile(oldMaster);
        return featErr(out, 500, "Could not save the new key.");
      }
      root.set("ok", Json::boolean(true));
      root.set("keyVersion",
               Json::number(static_cast<double>(g_keyVersion)));
      root.set("version", Json::number(static_cast<double>(g_keyVersion)));
      root.set("keySource", Json::string(g_keySource));
      root.set("keyFileUpdated", Json::boolean(keyFileUpdated));
      if (g_keySource == "env")
        root.set("note", Json::string(
            "Set HACKO_ENCRYPTION_KEY to the new key before restart. "
            "The old key no longer opens this database."));
      else
        root.set("note", Json::string(
            "Key file updated. The old key no longer opens this "
            "database."));
    }
    audit("ekm_rotated", req.ip, user.username);
    out = jsonResponse(200, root);
    return true;
  }

  // Activity across every room the user can access.
  if ((route == "/api/activity" || route == "/api/activity/reactions") &&
      method == "GET") {
    if (!rateAllow("activity:" + user.id, 120, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string type = query.count("type") ? toLower(query.at("type")) : "all";
    if (route == "/api/activity/reactions") type = "reactions";
    if (type != "all" && type != "reactions" && type != "mentions" &&
        type != "threads")
      return featErr(out, 400, "Activity type is not valid.");
    long long limit = query.count("limit")
        ? std::atoll(query.at("limit").c_str()) : 50;
    if (limit < 1) limit = 1;
    if (limit > 200) limit = 200;
    std::lock_guard<std::mutex> lock(g_dbMutex);
    auto roomNameLocked = [&](const std::string& room) {
      const Channel* channel = findChannelLocked(room);
      if (channel) return "#" + channel->name;
      if (room.rfind("dm.", 0) == 0) {
        auto audience = dmAudience(room);
        for (auto& memberId : audience) {
          if (memberId == user.id) continue;
          const User* other = findUserLocked(memberId);
          if (other) return other->displayName.empty() ? other->username
                                                       : other->displayName;
        }
      }
      return room;
    };
    struct ActivityItem {
      long long ts = 0;
      Json json;
    };
    std::vector<ActivityItem> reactionItems, mentionItems, threadItems;
    std::string needle = "@" + user.username;
    for (auto& m : g_db.messages) {
      if (m.deleted) continue;
      if (!canAccessRoomLocked(user, m.room)) continue;
      if ((type == "all" || type == "reactions") &&
          m.authorId == user.id && !m.reactions.empty()) {
        for (auto& kv : m.reactions) {
          Json userIds = Json::array();
          Json users = Json::array();
          for (auto& reactorId : kv.second) {
            if (reactorId == user.id) continue;
            if (authorHiddenLocked(user.id, reactorId)) continue;
            const User* reactor = findUserLocked(reactorId);
            if (!reactor) continue;
            userIds.arr.push_back(Json::string(reactorId));
            Json entry = Json::object();
            entry.set("id", Json::string(reactor->id));
            entry.set("username", Json::string(reactor->username));
            entry.set("displayName", Json::string(
                reactor->displayName.empty() ? reactor->username
                                             : reactor->displayName));
            users.arr.push_back(entry);
          }
          if (userIds.arr.empty()) continue;
          Json item = Json::object();
          item.set("type", Json::string("reaction"));
          item.set("emoji", Json::string(kv.first));
          item.set("userIds", userIds);
          item.set("users", users);
          item.set("message", decorateMessageLocked(m, user.id));
          item.set("messageId", Json::string(m.id));
          item.set("room", Json::string(m.room));
          item.set("roomName", Json::string(roomNameLocked(m.room)));
          item.set("ts", Json::number(static_cast<double>(m.ts)));
          reactionItems.push_back({m.ts, item});
        }
      }
      if ((type == "all" || type == "mentions") &&
          m.authorId != user.id &&
          !authorHiddenLocked(user.id, m.authorId) &&
          toLower(m.text).find(needle) != std::string::npos) {
        Json item = Json::object();
        item.set("type", Json::string("mention"));
        item.set("message", decorateMessageLocked(m, user.id));
        item.set("messageId", Json::string(m.id));
        item.set("room", Json::string(m.room));
        item.set("roomName", Json::string(roomNameLocked(m.room)));
        item.set("ts", Json::number(static_cast<double>(m.ts)));
        mentionItems.push_back({m.ts, item});
      }
    }
    if (type == "all" || type == "threads") {
      std::vector<std::string> followed;
      for (auto& follow : g_db.threadFollows)
        if (follow.userId == user.id) followed.push_back(follow.messageId);
      for (auto& m : g_db.messages) {
        if (m.deleted || !m.parentId.empty()) continue;
        if (!canAccessRoomLocked(user, m.room)) continue;
        long long replies = 0, lastReplyAt = 0;
        bool iReplied = false;
        for (auto& reply : g_db.messages) {
          if (reply.parentId != m.id || reply.deleted) continue;
          replies++;
          if (reply.ts > lastReplyAt) lastReplyAt = reply.ts;
          if (reply.authorId == user.id) iReplied = true;
        }
        if (replies == 0) continue;
        if (m.authorId != user.id && !iReplied &&
            !containsId(followed, m.id))
          continue;
        Json item = Json::object();
        item.set("type", Json::string("thread"));
        item.set("message", decorateMessageLocked(m, user.id));
        item.set("messageId", Json::string(m.id));
        item.set("room", Json::string(m.room));
        item.set("roomName", Json::string(roomNameLocked(m.room)));
        item.set("replyCount", Json::number(static_cast<double>(replies)));
        item.set("lastReplyAt",
                 Json::number(static_cast<double>(lastReplyAt)));
        item.set("ts", Json::number(static_cast<double>(lastReplyAt)));
        threadItems.push_back({lastReplyAt, item});
      }
    }
    auto finishList = [&](std::vector<ActivityItem>& items) {
      std::sort(items.begin(), items.end(),
                [](const ActivityItem& a, const ActivityItem& b) {
                  return a.ts > b.ts;
                });
      Json list = Json::array();
      for (auto& item : items) {
        if (static_cast<long long>(list.arr.size()) >= limit) break;
        list.arr.push_back(item.json);
      }
      return list;
    };
    Json reactions = finishList(reactionItems);
    Json mentions = finishList(mentionItems);
    Json threads = finishList(threadItems);
    Json root = Json::object();
    root.set("type", Json::string(type));
    root.set("reactions", reactions);
    root.set("mentions", mentions);
    root.set("threads", threads);
    if (type == "reactions") root.set("items", reactions);
    else if (type == "mentions") root.set("items", mentions);
    else if (type == "threads") root.set("items", threads);
    else {
      std::vector<ActivityItem> all;
      all.insert(all.end(), reactionItems.begin(), reactionItems.end());
      all.insert(all.end(), mentionItems.begin(), mentionItems.end());
      all.insert(all.end(), threadItems.begin(), threadItems.end());
      root.set("items", finishList(all));
    }
    out = jsonResponse(200, root);
    return true;
  }

  // Checklist state per message and user, collapsed per message and user.
  if (parts.size() == 4 && parts[0] == "api" && parts[1] == "messages" &&
      (parts[3] == "checklist" || parts[3] == "collapsed")) {
    bool isChecklist = parts[3] == "checklist";
    std::string messageId = parts[2];
    if (!validRoomId(messageId))
      return featErr(out, 404, "Message not found.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Message* msg = findMessageMutLocked(messageId);
    if (!msg || msg->deleted || !canAccessRoomLocked(user, msg->room))
      return featErr(out, 404, "Message not found.");
    std::string room = msg->room;
    std::string kind = isChecklist ? "checklist_state" : "collapsed_state";
    auto stateJson = [&]() {
      Extra* extra = findExtraLocked(kind, user.id, messageId);
      Json data = Json::object();
      if (extra) extraData(*extra, data);
      Json root = Json::object();
      root.set("ok", Json::boolean(true));
      root.set("messageId", Json::string(messageId));
      root.set("room", Json::string(room));
      root.set("updated", Json::number(
          static_cast<double>(extra ? extra->updated : 0)));
      if (isChecklist) {
        Json items = Json::object();
        const Json* stored = data.find("items");
        if (stored && stored->type == Json::Obj) items = *stored;
        Json checkedIndexes = Json::array();
        for (auto& kv : items.obj)
          if (kv.second.type == Json::Bool && kv.second.b)
            checkedIndexes.arr.push_back(
                Json::number(std::atoll(kv.first.c_str())));
        root.set("items", items);
        root.set("checkedIndexes", checkedIndexes);
        root.set("checked", checkedIndexes);
      } else {
        root.set("collapsed", Json::boolean(data.getBool("collapsed")));
      }
      return root;
    };
    if (method == "GET") {
      out = jsonResponse(200, stateJson());
      return true;
    }
    if (method != "PUT" && method != "POST" && method != "PATCH")
      return featErr(out, 405, "Method not allowed.");
    Extra* extra = findExtraLocked(kind, user.id, messageId);
    Json data = Json::object();
    if (extra) extraData(*extra, data);
    if (isChecklist) {
      Json items = Json::object();
      const Json* stored = data.find("items");
      if (stored && stored->type == Json::Obj) items = *stored;
      const Json* itemsField = body.find("items");
      const Json* checkedField = body.find("checked");
      if (checkedField && checkedField->type != Json::Arr)
        checkedField = nullptr;  // single item form uses checked as a bool
      if (!checkedField) checkedField = body.find("checkedIndexes");
      if (itemsField) {
        if (itemsField->type != Json::Obj)
          return featErr(out, 400, "Checklist items are not valid.");
        for (auto& kv : itemsField->obj) {
          long long index = std::atoll(kv.first.c_str());
          if (index < 0 || index > 500 || kv.second.type != Json::Bool ||
              std::to_string(index) != kv.first)
            return featErr(out, 400, "Checklist items are not valid.");
          items.set(kv.first, kv.second);
        }
      } else if (checkedField) {
        if (checkedField->type != Json::Arr)
          return featErr(out, 400, "Checklist items are not valid.");
        items = Json::object();
        for (auto& entry : checkedField->arr) {
          if (entry.type != Json::Num) continue;
          long long index = static_cast<long long>(entry.num);
          if (index < 0 || index > 500)
            return featErr(out, 400, "Checklist items are not valid.");
          items.set(std::to_string(index), Json::boolean(true));
        }
      } else if (body.find("index")) {
        long long index = body.getInt("index", -1);
        if (index < 0 || index > 500 || !body.find("checked") ||
            body.find("checked")->type != Json::Bool)
          return featErr(out, 400, "Checklist item is not valid.");
        items.set(std::to_string(index),
                  Json::boolean(body.getBool("checked")));
      } else {
        return featErr(out, 400, "Checklist item is not valid.");
      }
      data.set("items", items);
    } else {
      const Json* collapsedField = body.find("collapsed");
      if (!collapsedField || collapsedField->type != Json::Bool)
        return featErr(out, 400, "collapsed is required.");
      data.set("collapsed", Json::boolean(collapsedField->b));
    }
    upsertExtraLocked(kind, user.id, room, messageId, data);
    saveDbLocked();
    out = jsonResponse(200, stateJson());
    return true;
  }
  if (route == "/api/checklists" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json items = Json::array();
    for (auto& extra : g_db.extras) {
      if (extra.kind != "checklist_state" || extra.ownerId != user.id)
        continue;
      Json data;
      extraData(extra, data);
      Json entry = Json::object();
      entry.set("messageId", Json::string(extra.targetId));
      entry.set("room", Json::string(extra.room));
      Json stored = Json::object();
      const Json* storedItems = data.find("items");
      if (storedItems && storedItems->type == Json::Obj)
        stored = *storedItems;
      Json checkedIndexes = Json::array();
      for (auto& kv : stored.obj)
        if (kv.second.type == Json::Bool && kv.second.b)
          checkedIndexes.arr.push_back(
              Json::number(std::atoll(kv.first.c_str())));
      entry.set("items", stored);
      entry.set("checkedIndexes", checkedIndexes);
      entry.set("updated",
                Json::number(static_cast<double>(extra.updated)));
      items.arr.push_back(entry);
    }
    Json root = Json::object();
    root.set("items", items);
    root.set("checklists", items);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/collapsed" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json items = Json::array();
    Json collapsed = Json::array();
    for (auto& extra : g_db.extras) {
      if (extra.kind != "collapsed_state" || extra.ownerId != user.id)
        continue;
      Json data;
      extraData(extra, data);
      bool isCollapsed = data.getBool("collapsed");
      Json entry = Json::object();
      entry.set("messageId", Json::string(extra.targetId));
      entry.set("room", Json::string(extra.room));
      entry.set("collapsed", Json::boolean(isCollapsed));
      entry.set("updated",
                Json::number(static_cast<double>(extra.updated)));
      items.arr.push_back(entry);
      if (isCollapsed) collapsed.arr.push_back(Json::string(extra.targetId));
    }
    Json root = Json::object();
    root.set("items", items);
    root.set("collapsed", collapsed);
    out = jsonResponse(200, root);
    return true;
  }

  // Sidebar sections, stored in the sidebar_section and section_channel
  // extras the panel already uses, with order and assignment endpoints.
  if (route.rfind("/api/sidebar", 0) == 0) {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    auto sectionsJson = [&]() {
      struct Section {
        std::string id, name;
        long long order = 0;
        bool collapsed = false;
        std::vector<std::string> channelIds;
      };
      std::vector<Section> sections;
      for (auto& extra : g_db.extras) {
        if (extra.kind != "sidebar_section" || extra.ownerId != user.id)
          continue;
        Json data;
        extraData(extra, data);
        Section section;
        section.id = extra.id;
        section.name = data.getStr("name");
        section.order = data.getInt("order");
        section.collapsed = data.getBool("collapsed");
        sections.push_back(section);
      }
      Json assignments = Json::object();
      for (auto& extra : g_db.extras) {
        if (extra.kind != "section_channel" || extra.ownerId != user.id)
          continue;
        Json data;
        extraData(extra, data);
        std::string sectionId = data.getStr("sectionId");
        std::string channelId = data.getStr("channelId");
        if (channelId.empty()) channelId = extra.targetId;
        if (sectionId.empty() || channelId.empty()) continue;
        for (auto& section : sections) {
          if (section.id != sectionId) continue;
          if (!containsId(section.channelIds, channelId))
            section.channelIds.push_back(channelId);
          assignments.set(channelId, Json::string(sectionId));
        }
      }
      std::sort(sections.begin(), sections.end(),
                [](const Section& a, const Section& b) {
                  if (a.order != b.order) return a.order < b.order;
                  return a.id < b.id;
                });
      Json list = Json::array();
      for (auto& section : sections) {
        Json entry = Json::object();
        entry.set("id", Json::string(section.id));
        entry.set("name", Json::string(section.name));
        entry.set("order", Json::number(static_cast<double>(section.order)));
        entry.set("collapsed", Json::boolean(section.collapsed));
        entry.set("channelIds", strListJson(section.channelIds));
        entry.set("channels", strListJson(section.channelIds));
        list.arr.push_back(entry);
      }
      Json root = Json::object();
      root.set("ok", Json::boolean(true));
      root.set("sections", list);
      root.set("assignments", assignments);
      return root;
    };
    if (route == "/api/sidebar" && method == "GET") {
      out = jsonResponse(200, sectionsJson());
      return true;
    }
    if (route == "/api/sidebar/sections" && method == "POST") {
      std::string name = trim(body.getStr("name"));
      if (name.empty() || name.size() > 60 || hasControl(name, false) ||
          !validUtf8(name))
        return featErr(out, 400, "Section name is not valid.");
      long long count = 0;
      for (auto& extra : g_db.extras)
        if (extra.kind == "sidebar_section" && extra.ownerId == user.id)
          count++;
      if (count >= 50) return featErr(out, 400, "Too many sections.");
      Json data = Json::object();
      data.set("name", Json::string(name));
      data.set("order", Json::number(static_cast<double>(
          body.find("order") ? body.getInt("order") : count)));
      data.set("collapsed", Json::boolean(body.getBool("collapsed")));
      Extra extra;
      extra.id = makeId("x");
      extra.kind = "sidebar_section";
      extra.ownerId = user.id;
      extra.dataJson = jsonStringify(data);
      extra.created = extra.updated = nowMs();
      g_db.extras.push_back(extra);
      saveDbLocked();
      Json root = sectionsJson();
      for (auto& section : root.find("sections")->arr)
        if (section.getStr("id") == extra.id)
          root.set("section", section);
      out = jsonResponse(201, root);
      return true;
    }
    if (parts.size() == 4 && parts[1] == "sidebar" &&
        parts[2] == "sections" &&
        (method == "PATCH" || method == "PUT" || method == "DELETE")) {
      Extra* section = nullptr;
      for (auto& extra : g_db.extras)
        if (extra.kind == "sidebar_section" && extra.ownerId == user.id &&
            extra.id == parts[3])
          section = &extra;
      if (!section) return featErr(out, 404, "Section not found.");
      if (method == "DELETE") {
        std::string sectionId = section->id;
        g_db.extras.erase(std::remove_if(
            g_db.extras.begin(), g_db.extras.end(),
            [&](const Extra& e) {
              if (e.ownerId != user.id) return false;
              if (e.kind == "sidebar_section" && e.id == sectionId)
                return true;
              if (e.kind == "section_channel") {
                Json data;
                return extraData(e, data) &&
                       data.getStr("sectionId") == sectionId;
              }
              return false;
            }), g_db.extras.end());
        saveDbLocked();
        out = jsonResponse(200, sectionsJson());
        return true;
      }
      Json data;
      extraData(*section, data);
      if (body.find("name")) {
        std::string name = trim(body.getStr("name"));
        if (name.empty() || name.size() > 60 || hasControl(name, false) ||
            !validUtf8(name))
          return featErr(out, 400, "Section name is not valid.");
        data.set("name", Json::string(name));
      }
      if (body.find("order"))
        data.set("order",
                 Json::number(static_cast<double>(body.getInt("order"))));
      if (body.find("collapsed"))
        data.set("collapsed", Json::boolean(body.getBool("collapsed")));
      section->dataJson = jsonStringify(data);
      section->updated = nowMs();
      saveDbLocked();
      out = jsonResponse(200, sectionsJson());
      return true;
    }
    if (route == "/api/sidebar/reorder" && method == "POST") {
      const Json* ids = body.find("sectionIds");
      if (!ids) ids = body.find("order");
      if (!ids || ids->type != Json::Arr)
        return featErr(out, 400, "sectionIds is required.");
      long long order = 0;
      for (auto& entry : ids->arr) {
        if (entry.type != Json::Str) continue;
        for (auto& extra : g_db.extras) {
          if (extra.kind != "sidebar_section" ||
              extra.ownerId != user.id || extra.id != entry.str)
            continue;
          Json data;
          extraData(extra, data);
          data.set("order", Json::number(static_cast<double>(order)));
          extra.dataJson = jsonStringify(data);
          extra.updated = nowMs();
        }
        order++;
      }
      saveDbLocked();
      out = jsonResponse(200, sectionsJson());
      return true;
    }
    if (route == "/api/sidebar/assign" &&
        (method == "POST" || method == "PUT" || method == "DELETE")) {
      std::string channelId = body.getStr("channelId");
      if (channelId.empty()) channelId = body.getStr("room");
      const Json* sectionField = body.find("sectionId");
      std::string sectionId = sectionField && sectionField->type == Json::Str
          ? sectionField->str : "";
      if (channelId.empty() || !validRoomId(channelId))
        return featErr(out, 400, "Channel is not valid.");
      if (!canAccessRoomLocked(user, channelId))
        return featErr(out, 403, "No access to that room.");
      // One section per channel for this user.
      g_db.extras.erase(std::remove_if(
          g_db.extras.begin(), g_db.extras.end(),
          [&](const Extra& e) {
            if (e.kind != "section_channel" || e.ownerId != user.id)
              return false;
            Json data;
            if (!extraData(e, data)) return false;
            std::string assigned = data.getStr("channelId");
            if (assigned.empty()) assigned = e.targetId;
            return assigned == channelId;
          }), g_db.extras.end());
      if (method != "DELETE" && !sectionId.empty()) {
        bool sectionExists = false;
        for (auto& extra : g_db.extras)
          if (extra.kind == "sidebar_section" &&
              extra.ownerId == user.id && extra.id == sectionId)
            sectionExists = true;
        if (!sectionExists) return featErr(out, 404, "Section not found.");
        Json data = Json::object();
        data.set("sectionId", Json::string(sectionId));
        data.set("channelId", Json::string(channelId));
        Extra extra;
        extra.id = makeId("x");
        extra.kind = "section_channel";
        extra.ownerId = user.id;
        extra.targetId = channelId;
        extra.dataJson = jsonStringify(data);
        extra.created = extra.updated = nowMs();
        g_db.extras.push_back(extra);
      }
      saveDbLocked();
      out = jsonResponse(200, sectionsJson());
      return true;
    }
    return featErr(out, 404, "Not found.");
  }

  // Per user digest across joined rooms.
  if ((route == "/api/digest" || route == "/api/summary/digest") &&
      method == "GET") {
    if (!rateAllow("digest:" + user.id, 60, 60))
      return featErr(out, 429, "Slow down a bit.");
    long long hours = query.count("hours")
        ? std::atoll(query.at("hours").c_str()) : 24;
    if (hours < 1) hours = 1;
    if (hours > 24 * 30) hours = 24 * 30;
    long long since = query.count("since")
        ? std::atoll(query.at("since").c_str())
        : nowMs() - hours * 3600 * 1000;
    std::lock_guard<std::mutex> lock(g_dbMutex);
    std::vector<std::string> rooms;
    for (auto& channel : g_db.channels)
      if (isJoinedRoomLocked(user, channel.id)) rooms.push_back(channel.id);
    for (auto& other : g_db.users) {
      if (other.id == user.id || other.bot) continue;
      std::string dm = dmRoomId(user.id, other.id);
      bool any = false;
      for (auto& m : g_db.messages)
        if (m.room == dm && m.ts >= since && !m.deleted) any = true;
      if (any) rooms.push_back(dm);
    }
    Json roomList = Json::array();
    Json allActions = Json::array();
    Json mentionList = Json::array();
    long long totalUnread = 0, totalMentions = 0, totalMessages = 0;
    std::string needle = "@" + user.username;
    for (auto& room : rooms) {
      std::vector<const Message*> msgs;
      long long mentions = 0;
      for (auto& m : g_db.messages) {
        if (m.room != room || m.deleted || m.text.empty() ||
            m.ts < since)
          continue;
        if (authorHiddenLocked(user.id, m.authorId)) continue;
        msgs.push_back(&m);
        if (m.authorId != user.id &&
            toLower(m.text).find(needle) != std::string::npos) {
          mentions++;
          if (mentionList.arr.size() < 50)
            mentionList.arr.push_back(decorateMessageLocked(m, user.id));
        }
      }
      long long unread = unreadCountLocked(user, room);
      totalUnread += unread;
      totalMentions += mentions;
      totalMessages += static_cast<long long>(msgs.size());
      if (msgs.empty() && unread == 0) continue;
      Json summary = summarizeMessagesLocked(msgs);
      const Channel* channel = findChannelLocked(room);
      std::string roomName = channel ? "#" + channel->name : room;
      if (!channel && room.rfind("dm.", 0) == 0) {
        auto audience = dmAudience(room);
        for (auto& memberId : audience) {
          if (memberId == user.id) continue;
          const User* other = findUserLocked(memberId);
          if (other)
            roomName = other->displayName.empty() ? other->username
                                                  : other->displayName;
        }
      }
      Json entry = Json::object();
      entry.set("room", Json::string(room));
      entry.set("roomName", Json::string(roomName));
      entry.set("unread", Json::number(static_cast<double>(unread)));
      entry.set("mentions", Json::number(static_cast<double>(mentions)));
      entry.set("messageCount",
                Json::number(static_cast<double>(msgs.size())));
      entry.set("summary", *summary.find("summary"));
      entry.set("decisions", *summary.find("decisions"));
      entry.set("questions", *summary.find("questions"));
      entry.set("actionItems", *summary.find("actionItems"));
      roomList.arr.push_back(entry);
      const Json* actions = summary.find("actionItems");
      if (actions)
        for (auto& action : actions->arr) {
          // Mine first: assigned to me, or written by me.
          bool mine = action.getStr("assignee") == user.username ||
                      action.getStr("authorId") == user.id;
          Json copy = action;
          copy.set("roomName", Json::string(roomName));
          copy.set("mine", Json::boolean(mine));
          if (allActions.arr.size() < 50) allActions.arr.push_back(copy);
        }
    }
    std::sort(allActions.arr.begin(), allActions.arr.end(),
              [](const Json& a, const Json& b) {
                if (a.getBool("mine") != b.getBool("mine"))
                  return a.getBool("mine");
                return a.getInt("ts") > b.getInt("ts");
              });
    Json totals = Json::object();
    totals.set("unread", Json::number(static_cast<double>(totalUnread)));
    totals.set("mentions", Json::number(static_cast<double>(totalMentions)));
    totals.set("messages", Json::number(static_cast<double>(totalMessages)));
    totals.set("actionItems",
               Json::number(static_cast<double>(allActions.arr.size())));
    Json root = Json::object();
    root.set("since", Json::number(static_cast<double>(since)));
    root.set("hours", Json::number(static_cast<double>(hours)));
    root.set("totals", totals);
    root.set("rooms", roomList);
    root.set("actionItems", allActions);
    root.set("mentions", mentionList);
    out = jsonResponse(200, root);
    return true;
  }
  return false;
}

// ---- Parity v2 routes ----
// Called from handleFeatures after auth and CSRF. Returns true when
// the route was handled.
static std::string csvEscape(const std::string& value) {
  if (value.find_first_of(",\"\n\r") == std::string::npos) return value;
  std::string out = "\"";
  for (char c : value) {
    if (c == '"') out += "\"\"";
    else out += c;
  }
  return out + "\"";
}
static std::string dayStringUtc(long long ms) {
  std::time_t secs = static_cast<std::time_t>(ms / 1000);
  std::tm tmv{};
  gmtime_r(&secs, &tmv);
  char buf[16];
  std::strftime(buf, sizeof(buf), "%Y-%m-%d", &tmv);
  return buf;
}
static std::vector<std::string> wordTokens(const std::string& text) {
  std::vector<std::string> words;
  std::string current;
  for (char c : toLower(text)) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    if (ok) current += c;
    else {
      if (!current.empty()) words.push_back(current);
      current.clear();
    }
  }
  if (!current.empty()) words.push_back(current);
  return words;
}
static int editDistance(const std::string& a, const std::string& b) {
  std::vector<int> prev(b.size() + 1), cur(b.size() + 1);
  for (size_t j = 0; j <= b.size(); j++) prev[j] = static_cast<int>(j);
  for (size_t i = 1; i <= a.size(); i++) {
    cur[0] = static_cast<int>(i);
    for (size_t j = 1; j <= b.size(); j++) {
      int cost = a[i - 1] == b[j - 1] ? 0 : 1;
      cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost});
    }
    prev = cur;
  }
  return prev[b.size()];
}
static void collectExtraText(const Json& value, std::string& out, int depth) {
  if (depth > 4 || out.size() > 4000) return;
  if (value.type == Json::Str) {
    if (!out.empty()) out += " ";
    out += value.str;
  } else if (value.type == Json::Arr) {
    for (auto& item : value.arr) collectExtraText(item, out, depth + 1);
  } else if (value.type == Json::Obj) {
    for (auto& kv : value.obj) {
      if (kv.first == "tokenHash" || kv.first == "tokenEnc" ||
          kv.first == "secretHash" || kv.first == "codeHash")
        continue;
      collectExtraText(kv.second, out, depth + 1);
    }
  }
}
static std::string extraTitleText(const Json& data, const std::string& fallback) {
  for (const char* key : {"title", "name", "label", "heading", "text"})
    if (!trim(data.getStr(key)).empty()) return trim(data.getStr(key)).substr(0, 200);
  return fallback;
}

// Local dictionary translation. Honest coverage: unknown words stay.
static const std::map<std::string, std::map<std::string, std::string>>&
translateDict() {
  static const std::map<std::string, std::map<std::string, std::string>> dict = {
    {"es", {{"hello", "hola"}, {"hi", "hola"}, {"thanks", "gracias"},
      {"thank you", "gracias"}, {"please", "por favor"}, {"yes", "si"},
      {"no", "no"}, {"good morning", "buenos dias"},
      {"good night", "buenas noches"}, {"goodbye", "adios"},
      {"welcome", "bienvenido"}, {"how are you", "como estas"},
      {"friend", "amigo"}, {"friends", "amigos"}, {"team", "equipo"},
      {"meeting", "reunion"}, {"today", "hoy"}, {"tomorrow", "manana"},
      {"yesterday", "ayer"}, {"message", "mensaje"}, {"channel", "canal"},
      {"file", "archivo"}, {"work", "trabajo"}, {"help", "ayuda"},
      {"need", "necesito"}, {"want", "quiero"}, {"great", "genial"},
      {"good", "bueno"}, {"bad", "malo"}, {"new", "nuevo"},
      {"update", "actualizacion"}, {"done", "listo"}, {"later", "luego"},
      {"now", "ahora"}, {"here", "aqui"}, {"there", "alli"},
      {"what", "que"}, {"when", "cuando"}, {"where", "donde"},
      {"why", "por que"}, {"who", "quien"}, {"question", "pregunta"},
      {"answer", "respuesta"}, {"problem", "problema"}, {"fix", "arreglar"},
      {"build", "construir"}, {"test", "prueba"}, {"launch", "lanzamiento"},
      {"morning", "manana"}, {"afternoon", "tarde"}, {"evening", "noche"},
      {"week", "semana"}, {"day", "dia"}, {"time", "tiempo"},
      {"people", "gente"}, {"everyone", "todos"}, {"love", "amor"},
      {"see you later", "hasta luego"}, {"of course", "por supuesto"},
      {"i", "yo"}, {"you", "tu"}, {"we", "nosotros"}, {"the", "el"},
      {"and", "y"}, {"is", "es"}, {"are", "son"}, {"to", "a"},
      {"in", "en"}, {"for", "para"}, {"with", "con"}, {"this", "esto"},
      {"that", "eso"}, {"very", "muy"}, {"much", "mucho"}}},
    {"fr", {{"hello", "bonjour"}, {"hi", "salut"}, {"thanks", "merci"},
      {"thank you", "merci"}, {"please", "s'il vous plait"}, {"yes", "oui"},
      {"no", "non"}, {"good morning", "bonjour"}, {"good night", "bonne nuit"},
      {"goodbye", "au revoir"}, {"welcome", "bienvenue"},
      {"how are you", "comment allez-vous"}, {"friend", "ami"},
      {"friends", "amis"}, {"team", "equipe"}, {"meeting", "reunion"},
      {"today", "aujourd'hui"}, {"tomorrow", "demain"}, {"yesterday", "hier"},
      {"message", "message"}, {"channel", "canal"}, {"file", "fichier"},
      {"work", "travail"}, {"help", "aide"}, {"need", "besoin"},
      {"want", "veux"}, {"great", "super"}, {"good", "bon"},
      {"bad", "mauvais"}, {"new", "nouveau"}, {"update", "mise a jour"},
      {"done", "termine"}, {"later", "plus tard"}, {"now", "maintenant"},
      {"here", "ici"}, {"there", "la"}, {"what", "quoi"}, {"when", "quand"},
      {"where", "ou"}, {"why", "pourquoi"}, {"who", "qui"},
      {"question", "question"}, {"answer", "reponse"}, {"problem", "probleme"},
      {"fix", "corriger"}, {"build", "construire"}, {"test", "test"},
      {"launch", "lancement"}, {"morning", "matin"}, {"afternoon", "apres-midi"},
      {"evening", "soir"}, {"week", "semaine"}, {"day", "jour"},
      {"time", "temps"}, {"people", "gens"}, {"everyone", "tout le monde"},
      {"love", "amour"}, {"see you later", "a plus tard"},
      {"of course", "bien sur"}, {"i", "je"}, {"you", "vous"},
      {"we", "nous"}, {"the", "le"}, {"and", "et"}, {"is", "est"},
      {"are", "sont"}, {"to", "a"}, {"in", "dans"}, {"for", "pour"},
      {"with", "avec"}, {"this", "ceci"}, {"that", "cela"},
      {"very", "tres"}, {"much", "beaucoup"}}},
    {"de", {{"hello", "hallo"}, {"hi", "hallo"}, {"thanks", "danke"},
      {"thank you", "danke"}, {"please", "bitte"}, {"yes", "ja"},
      {"no", "nein"}, {"good morning", "guten morgen"},
      {"good night", "gute nacht"}, {"goodbye", "auf wiedersehen"},
      {"welcome", "willkommen"}, {"how are you", "wie geht es dir"},
      {"friend", "freund"}, {"friends", "freunde"}, {"team", "team"},
      {"meeting", "besprechung"}, {"today", "heute"}, {"tomorrow", "morgen"},
      {"yesterday", "gestern"}, {"message", "nachricht"}, {"channel", "kanal"},
      {"file", "datei"}, {"work", "arbeit"}, {"help", "hilfe"},
      {"need", "brauche"}, {"want", "will"}, {"great", "grossartig"},
      {"good", "gut"}, {"bad", "schlecht"}, {"new", "neu"},
      {"update", "aktualisierung"}, {"done", "fertig"}, {"later", "spaeter"},
      {"now", "jetzt"}, {"here", "hier"}, {"there", "dort"},
      {"what", "was"}, {"when", "wann"}, {"where", "wo"}, {"why", "warum"},
      {"who", "wer"}, {"question", "frage"}, {"answer", "antwort"},
      {"problem", "problem"}, {"fix", "beheben"}, {"build", "bauen"},
      {"test", "test"}, {"launch", "start"}, {"morning", "morgen"},
      {"afternoon", "nachmittag"}, {"evening", "abend"}, {"week", "woche"},
      {"day", "tag"}, {"time", "zeit"}, {"people", "leute"},
      {"everyone", "alle"}, {"love", "liebe"},
      {"see you later", "bis spaeter"}, {"of course", "natuerlich"},
      {"i", "ich"}, {"you", "du"}, {"we", "wir"}, {"the", "der"},
      {"and", "und"}, {"is", "ist"}, {"are", "sind"}, {"to", "zu"},
      {"in", "in"}, {"for", "fuer"}, {"with", "mit"}, {"this", "dies"},
      {"that", "das"}, {"very", "sehr"}, {"much", "viel"}}}};
  return dict;
}
static bool translateWord(const std::string& word, const std::string& source,
                          const std::string& target, std::string& out) {
  const auto& dict = translateDict();
  if (source == target) { out = word; return true; }
  if (source == "en") {
    auto lang = dict.find(target);
    if (lang == dict.end()) return false;
    auto it = lang->second.find(word);
    if (it == lang->second.end()) return false;
    out = it->second;
    return true;
  }
  // Reverse lookup into English first.
  std::string english;
  auto lang = dict.find(source);
  if (lang != dict.end()) {
    for (auto& kv : lang->second)
      if (kv.second == word) { english = kv.first; break; }
  }
  if (english.empty()) return false;
  if (target == "en") { out = english; return true; }
  return translateWord(english, "en", target, out);
}
static std::string capitalizeFirst(std::string s) {
  if (!s.empty() && s[0] >= 'a' && s[0] <= 'z')
    s[0] = static_cast<char>(s[0] - 'a' + 'A');
  return s;
}
// Workflow v2 execution. Caller holds g_dbMutex and broadcasts the
// generated messages after dropping the lock.
static std::string workflowVariableText(const Json& value) {
  if (value.type == Json::Str) return value.str;
  if (value.type == Json::Bool) return value.b ? "true" : "false";
  if (value.type == Json::Num) {
    if (value.num == std::floor(value.num))
      return std::to_string(static_cast<long long>(value.num));
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%g", value.num);
    return buf;
  }
  return "";
}
static std::string substituteVariables(
    const std::string& text,
    const std::map<std::string, std::string>& variables) {
  std::string out;
  size_t pos = 0;
  while (pos < text.size()) {
    size_t open = text.find("{{", pos);
    if (open == std::string::npos) { out += text.substr(pos); break; }
    size_t close = text.find("}}", open + 2);
    if (close == std::string::npos) { out += text.substr(pos); break; }
    out += text.substr(pos, open - pos);
    std::string name = trim(text.substr(open + 2, close - open - 2));
    auto it = variables.find(name);
    if (it != variables.end()) out += it->second;
    pos = close + 2;
  }
  return out;
}
static bool runWorkflowV2Locked(Extra workflow, User runner,
                                const Json& trigger,
                                const std::string& roomOverride,
                                std::vector<GeneratedMsg>& generated,
                                int& ran, bool& skipped,
                                std::string& error,
                                std::string& historyId) {
  ran = 0;
  skipped = false;
  error = "Workflow is not valid.";
  Json data;
  if (!extraData(workflow, data)) return false;
  std::string triggerType = trigger.getStr("type", "manual");
  std::map<std::string, std::string> variables;
  const Json* defaults = data.find("variables");
  if (defaults && defaults->type == Json::Obj)
    for (auto& kv : defaults->obj)
      variables[kv.first] = workflowVariableText(kv.second);
  const Json* values = trigger.find("values");
  if (values && values->type == Json::Obj)
    for (auto& kv : values->obj)
      variables[kv.first] = workflowVariableText(kv.second);
  variables["user"] = runner.username;
  variables["userId"] = runner.id;
  variables["trigger"] = triggerType;
  std::string room = !roomOverride.empty() ? roomOverride : workflow.room;
  if (room.empty()) room = data.getStr("room");
  variables["room"] = room;
  // Required form fields.
  const Json* fields = data.find("formFields");
  if (!fields || fields->type != Json::Arr) fields = data.find("fields");
  if (triggerType == "form" && fields && fields->type == Json::Arr) {
    for (auto& field : fields->arr) {
      if (field.type != Json::Obj || !field.getBool("required")) continue;
      std::string name = field.getStr("name");
      if (!name.empty() && trim(variables[name]).empty()) {
        error = "Form field is required: " + name + ".";
        return false;
      }
    }
  }
  // Conditions: equals, contains, greater (and a few close cousins).
  std::vector<Json> conditions;
  const Json* conditionList = data.find("conditions");
  if (conditionList && conditionList->type == Json::Arr)
    conditions = conditionList->arr;
  const Json* single = data.find("condition");
  if (single && single->type == Json::Obj) conditions.push_back(*single);
  bool conditionsMet = true;
  for (auto& condition : conditions) {
    if (condition.type != Json::Obj) continue;
    std::string field = condition.getStr("field", condition.getStr("name"));
    std::string op = toLower(condition.getStr(
        "op", condition.getStr("operator", "equals")));
    std::string expected = workflowVariableText(
        condition.find("value") ? *condition.find("value") : Json());
    std::string actual = variables.count(field) ? variables[field] : "";
    bool met = false;
    if (op == "equals" || op == "eq" || op == "is")
      met = toLower(actual) == toLower(expected);
    else if (op == "not_equals" || op == "ne")
      met = toLower(actual) != toLower(expected);
    else if (op == "contains")
      met = toLower(actual).find(toLower(expected)) != std::string::npos;
    else if (op == "greater" || op == "gt" || op == "less" || op == "lt") {
      char* endA = nullptr;
      char* endE = nullptr;
      double a = std::strtod(actual.c_str(), &endA);
      double e = std::strtod(expected.c_str(), &endE);
      bool numeric = endA && *endA == '\0' && endE && *endE == '\0' &&
                     !actual.empty() && !expected.empty();
      if (numeric) met = (op == "greater" || op == "gt") ? a > e : a < e;
      else met = (op == "greater" || op == "gt") ? actual > expected
                                                  : actual < expected;
    } else {
      error = "Workflow condition is not valid.";
      return false;
    }
    if (!met) conditionsMet = false;
  }
  auto recordHistory = [&](const std::string& status) {
    Extra history;
    history.id = makeId("x");
    history.kind = "workflow_run";
    history.ownerId = runner.id;
    history.room = room.empty() ? dmRoomId(runner.id, runner.id) : room;
    history.targetId = workflow.id;
    Json historyData = Json::object();
    historyData.set("workflowId", Json::string(workflow.id));
    historyData.set("triggerType", Json::string(triggerType));
    historyData.set("status", Json::string(status));
    historyData.set("ran", Json::number(ran));
    historyData.set("ts", Json::number(static_cast<double>(nowMs())));
    history.dataJson = jsonStringify(historyData);
    history.created = history.updated = nowMs();
    historyId = history.id;
    g_db.extras.push_back(history);
  };
  if (!conditionsMet) {
    skipped = true;
    recordHistory("skipped");
    error.clear();
    return true;
  }
  Json stepsHolder = Json::array();
  const Json* steps = data.find("steps");
  if (!steps || steps->type != Json::Arr || steps->arr.empty()) {
    if (!trim(data.getStr("stepMessage")).empty()) {
      Json st = Json::object();
      st.set("type", Json::string("post_message"));
      st.set("text", Json::string(data.getStr("stepMessage")));
      stepsHolder.arr.push_back(st);
    }
    if (!data.getStr("stepDmUser").empty()) {
      Json st = Json::object();
      st.set("type", Json::string("send_dm"));
      st.set("userId", Json::string(data.getStr("stepDmUser")));
      st.set("text", Json::string(data.getStr("stepDmText")));
      stepsHolder.arr.push_back(st);
    }
    if (!trim(data.getStr("stepTask")).empty()) {
      Json st = Json::object();
      st.set("type", Json::string("create_task"));
      st.set("title", Json::string(data.getStr("stepTask")));
      stepsHolder.arr.push_back(st);
    }
    steps = &stepsHolder;
  }
  if (steps->arr.empty() || steps->arr.size() > 10) {
    error = "Workflow needs 1 to 10 steps.";
    return false;
  }
  struct Plan {
    std::string type, room, userId, text, title, status, statusEmoji;
  };
  std::vector<Plan> plans;
  for (auto& step : steps->arr) {
    if (step.type != Json::Obj) return false;
    Plan plan;
    plan.type = step.getStr("type");
    if (plan.type == "message") plan.type = "post_message";
    if (plan.type == "dm") plan.type = "send_dm";
    if (plan.type == "task") plan.type = "create_task";
    if (plan.type == "list_item") plan.type = "create_list_item";
    plan.room = step.getStr("room", room);
    if (plan.room.empty()) plan.room = room;
    plan.userId = substituteVariables(step.getStr("userId"), variables);
    plan.text = trim(substituteVariables(step.getStr("text"), variables));
    plan.title = trim(substituteVariables(
        step.getStr("title", step.getStr("text")), variables));
    plan.status = trim(substituteVariables(
        step.getStr("status", step.getStr("text")), variables));
    plan.statusEmoji = step.getStr("statusEmoji");
    if (plan.type == "post_message") {
      if (plan.room.empty() || !validRoomId(plan.room) ||
          plan.text.empty() || plan.text.size() > 3900 ||
          hasControl(plan.text, true) || !validUtf8(plan.text)) {
        error = "Workflow step is not valid.";
        return false;
      }
      if (!canPostRoomLocked(runner, plan.room)) {
        error = "Workflow cannot post in that room.";
        return false;
      }
      int blockStatus = 403;
      std::string reason =
          postBlockReasonLocked(runner, plan.room, plan.text, blockStatus);
      if (!reason.empty()) { error = reason; return false; }
    } else if (plan.type == "send_dm") {
      const User* target = findUserLocked(plan.userId);
      if (!target || target->bot || plan.text.empty() ||
          plan.text.size() > 3900 || hasControl(plan.text, true) ||
          !validUtf8(plan.text)) {
        error = "Workflow step is not valid.";
        return false;
      }
      plan.room = dmRoomId(runner.id, plan.userId);
      int blockStatus = 403;
      std::string reason =
          postBlockReasonLocked(runner, plan.room, plan.text, blockStatus);
      if (!reason.empty()) { error = reason; return false; }
    } else if (plan.type == "create_task" ||
               plan.type == "create_list_item") {
      if (plan.title.empty() || plan.title.size() > 300 ||
          hasControl(plan.title, true) || !validUtf8(plan.title)) {
        error = "Workflow step is not valid.";
        return false;
      }
      if (!plan.room.empty() &&
          (!validRoomId(plan.room) || !canPostRoomLocked(runner, plan.room))) {
        error = "Workflow cannot use that room.";
        return false;
      }
    } else if (plan.type == "set_status") {
      if (plan.status.size() > 100 || hasControl(plan.status, false) ||
          !validUtf8(plan.status) || !validStatusEmoji(plan.statusEmoji)) {
        error = "Workflow step is not valid.";
        return false;
      }
    } else {
      error = "Workflow step type is not valid.";
      return false;
    }
    plans.push_back(plan);
  }
  for (auto& plan : plans) {
    if (plan.type == "post_message" || plan.type == "send_dm") {
      Message msg;
      msg.id = makeId("m");
      msg.room = plan.room;
      msg.authorId = runner.id;
      msg.text = std::string(WORKFLOW_MARKER) + plan.text;
      msg.ts = nowMs();
      g_db.messages.push_back(msg);
      GeneratedMsg outMsg;
      outMsg.room = plan.room;
      outMsg.decorated = decorateMessageLocked(g_db.messages.back(), runner.id);
      generated.push_back(outMsg);
    } else if (plan.type == "create_task" ||
               plan.type == "create_list_item") {
      Extra item;
      item.id = makeId("x");
      item.kind = "list_item";
      item.ownerId = runner.id;
      item.room = plan.room;
      Json itemData = Json::object();
      itemData.set("title", Json::string(plan.title));
      itemData.set("done", Json::boolean(false));
      itemData.set("status", Json::string("todo"));
      itemData.set("workflowId", Json::string(workflow.id));
      item.dataJson = jsonStringify(itemData);
      item.created = item.updated = nowMs();
      g_db.extras.push_back(item);
      if (!plan.room.empty() && plan.room.rfind("dm.", 0) != 0 &&
          findChannelLocked(plan.room)) {
        TaskItem task;
        task.id = makeId("task");
        task.channelId = plan.room;
        task.title = plan.title;
        task.createdBy = runner.id;
        task.created = nowMs();
        g_db.tasks.push_back(task);
      }
    } else if (plan.type == "set_status") {
      User* fresh = findUserMutLocked(runner.id);
      if (fresh) {
        fresh->status = plan.status;
        if (!plan.statusEmoji.empty()) fresh->statusEmoji = plan.statusEmoji;
      }
    }
    ran++;
  }
  recordHistory("ok");
  error.clear();
  return true;
}
// STORE-method zip with CRC32, for workspace export.
static uint32_t zipCrc32(const std::string& data) {
  static uint32_t table[256];
  static bool ready = false;
  if (!ready) {
    for (uint32_t i = 0; i < 256; i++) {
      uint32_t c = i;
      for (int k = 0; k < 8; k++)
        c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      table[i] = c;
    }
    ready = true;
  }
  uint32_t crc = 0xFFFFFFFFu;
  for (unsigned char c : data)
    crc = table[(crc ^ c) & 0xff] ^ (crc >> 8);
  return crc ^ 0xFFFFFFFFu;
}
static void zipAppend16(std::string& out, uint16_t value) {
  out += static_cast<char>(value & 0xff);
  out += static_cast<char>((value >> 8) & 0xff);
}
static void zipAppend32(std::string& out, uint32_t value) {
  out += static_cast<char>(value & 0xff);
  out += static_cast<char>((value >> 8) & 0xff);
  out += static_cast<char>((value >> 16) & 0xff);
  out += static_cast<char>((value >> 24) & 0xff);
}
static std::string makeStoreZip(
    const std::vector<std::pair<std::string, std::string>>& files) {
  std::string out, central;
  for (auto& file : files) {
    uint32_t crc = zipCrc32(file.second);
    uint32_t offset = static_cast<uint32_t>(out.size());
    zipAppend32(out, 0x04034b50);
    zipAppend16(out, 20);
    zipAppend16(out, 0x0800);  // UTF-8 names
    zipAppend16(out, 0);       // STORE
    zipAppend16(out, 0);
    zipAppend16(out, 0x21);    // 1980-01-01
    zipAppend32(out, crc);
    zipAppend32(out, static_cast<uint32_t>(file.second.size()));
    zipAppend32(out, static_cast<uint32_t>(file.second.size()));
    zipAppend16(out, static_cast<uint16_t>(file.first.size()));
    zipAppend16(out, 0);
    out += file.first;
    out += file.second;
    zipAppend32(central, 0x02014b50);
    zipAppend16(central, 20);
    zipAppend16(central, 20);
    zipAppend16(central, 0x0800);
    zipAppend16(central, 0);
    zipAppend16(central, 0);
    zipAppend16(central, 0x21);
    zipAppend32(central, crc);
    zipAppend32(central, static_cast<uint32_t>(file.second.size()));
    zipAppend32(central, static_cast<uint32_t>(file.second.size()));
    zipAppend16(central, static_cast<uint16_t>(file.first.size()));
    zipAppend16(central, 0);
    zipAppend16(central, 0);
    zipAppend16(central, 0);
    zipAppend16(central, 0);
    zipAppend32(central, 0);
    zipAppend32(central, offset);
    central += file.first;
  }
  uint32_t centralOffset = static_cast<uint32_t>(out.size());
  out += central;
  zipAppend32(out, 0x06054b50);
  zipAppend16(out, 0);
  zipAppend16(out, 0);
  zipAppend16(out, static_cast<uint16_t>(files.size()));
  zipAppend16(out, static_cast<uint16_t>(files.size()));
  zipAppend32(out, static_cast<uint32_t>(central.size()));
  zipAppend32(out, centralOffset);
  zipAppend16(out, 0);
  return out;
}
static bool handleParityV2(const Request& req, const AuthContext& auth,
                           const std::string& route,
                           const std::string& method,
                           const std::vector<std::string>& parts,
                           const std::map<std::string, std::string>& query,
                           const Json& body, Response& out) {
  const User& user = auth.user;
  Json okJson = Json::object();
  okJson.set("ok", Json::boolean(true));
  (void)parts;

  // ---- Trusted devices ----
  if (route == "/api/auth/devices" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json devices = Json::array();
    std::vector<Json> entries;
    for (auto& extra : g_db.extras) {
      if (extra.kind != "trusted_device" || extra.ownerId != user.id)
        continue;
      Json data;
      if (!extraData(extra, data)) continue;
      Json entry = Json::object();
      entry.set("deviceId", Json::string(data.getStr("deviceId", extra.targetId)));
      entry.set("name", Json::string(data.getStr("name", "Device")));
      entry.set("kind", Json::string(data.getStr("kind", "web")));
      entry.set("trusted", Json::boolean(data.getBool("trusted")));
      entry.set("created", Json::number(static_cast<double>(
          data.getInt("created", extra.created))));
      entry.set("lastSeen", Json::number(static_cast<double>(
          data.getInt("lastSeen", extra.updated))));
      entries.push_back(entry);
    }
    std::sort(entries.begin(), entries.end(),
              [](const Json& a, const Json& b) {
                return a.getInt("lastSeen") > b.getInt("lastSeen");
              });
    for (auto& entry : entries) devices.arr.push_back(entry);
    Json root = Json::object();
    root.set("devices", devices);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/auth/devices" && method == "POST") {
    std::string deviceId = trim(body.getStr("deviceId"));
    std::string name = trim(body.getStr("name", body.getStr("deviceName")));
    std::string kind = trim(body.getStr("kind", "web"));
    if (!validDeviceId(deviceId))
      return featErr(out, 400, "Device is not valid.");
    if (name.size() > 80 || hasControl(name, false) || !validUtf8(name) ||
        kind.size() > 40 || hasControl(kind, false) || !validUtf8(kind))
      return featErr(out, 400, "Device is not valid.");
    const Json* trustedField = body.find("trusted");
    bool hasTrusted = trustedField && trustedField->type == Json::Bool;
    Json device;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      bool existed = findExtraLocked("trusted_device", user.id, deviceId);
      upsertTrustedDeviceLocked(user.id, deviceId, name, kind, hasTrusted,
                                hasTrusted && trustedField->b, &device);
      if (!existed && device.type != Json::Obj)
        return featErr(out, 400, "Too many devices.");
      if (!findExtraLocked("trusted_device", user.id, deviceId))
        return featErr(out, 400, "Too many devices.");
      saveDbLocked();
    }
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    Json entry = Json::object();
    entry.set("deviceId", Json::string(deviceId));
    entry.set("name", Json::string(device.getStr("name", "Device")));
    entry.set("kind", Json::string(device.getStr("kind", "web")));
    entry.set("trusted", Json::boolean(device.getBool("trusted")));
    entry.set("created", Json::number(static_cast<double>(device.getInt("created"))));
    entry.set("lastSeen", Json::number(static_cast<double>(device.getInt("lastSeen"))));
    root.set("device", entry);
    out = jsonResponse(200, root);
    return true;
  }
  if ((route == "/api/auth/devices" && method == "DELETE") ||
      (parts.size() == 4 && parts[0] == "api" && parts[1] == "auth" &&
       parts[2] == "devices" && method == "DELETE") ||
      (route == "/api/auth/devices/remove" && method == "POST")) {
    std::string deviceId = parts.size() == 4
        ? parts[3]
        : (query.count("deviceId") ? query.at("deviceId")
                                   : body.getStr("deviceId", body.getStr("id")));
    deviceId = trim(deviceId);
    if (!validDeviceId(deviceId))
      return featErr(out, 400, "Device is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    size_t before = g_db.extras.size();
    g_db.extras.erase(
        std::remove_if(g_db.extras.begin(), g_db.extras.end(),
            [&](const Extra& extra) {
              return extra.kind == "trusted_device" &&
                     extra.ownerId == user.id &&
                     extra.targetId == deviceId;
            }),
        g_db.extras.end());
    if (g_db.extras.size() == before)
      return featErr(out, 404, "Device not found.");
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }

  if (parts.size() == 4 && parts[0] == "api" && parts[1] == "auth" &&
      parts[2] == "devices" && (method == "PATCH" || method == "PUT")) {
    std::string deviceId = parts[3];
    std::string name = trim(body.getStr("name", body.getStr("deviceName")));
    if (!validDeviceId(deviceId) || name.size() > 80 ||
        hasControl(name, false) || !validUtf8(name))
      return featErr(out, 400, "Device is not valid.");
    const Json* trustedField = body.find("trusted");
    bool hasTrusted = trustedField && trustedField->type == Json::Bool;
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!findExtraLocked("trusted_device", user.id, deviceId))
      return featErr(out, 404, "Device not found.");
    Json device;
    upsertTrustedDeviceLocked(user.id, deviceId, name, body.getStr("kind"),
                              hasTrusted, hasTrusted && trustedField->b,
                              &device);
    saveDbLocked();
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("device", device);
    out = jsonResponse(200, root);
    return true;
  }

  // ---- Sign out everywhere ----
  if ((route == "/api/auth/signout-all" ||
       route == "/api/auth/accounts/signout-all") && method == "POST") {
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      for (auto it = g_db.sessions.begin(); it != g_db.sessions.end();) {
        if (it->second.userId == user.id) it = g_db.sessions.erase(it);
        else ++it;
      }
      queueAuditEventLocked("signout_all", user.id, "user=" + user.username);
      saveDbLocked();
    }
    audit("signout_all", req.ip, user.username);
    out = jsonResponse(200, okJson);
    out.headers = {{"Set-Cookie", "hacko_session=" + cookieFlags(true, 0)},
                   {"Set-Cookie", "hacko_csrf=" + cookieFlags(false, 0)}};
    for (auto& header : clearAccountCookies(user.id))
      out.headers.push_back(header);
    return true;
  }

  // ---- Password reset code, admin creates for support ----
  if (route == "/api/admin/password-reset" && method == "POST") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    if (!rateAllow("password-reset-admin:" + user.id, 20, 3600))
      return featErr(out, 429, "Too many reset codes. Try again later.");
    std::string wantedId = trim(body.getStr("userId", body.getStr("id")));
    std::string wantedName = toLower(trim(body.getStr("username")));
    std::string code;
    std::string targetId;
    std::string targetName;
    long long expiresAt = 0;
    int status = 201;
    std::string error;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const User* target = nullptr;
      if (!wantedId.empty()) target = findUserLocked(wantedId);
      else if (!wantedName.empty()) {
        std::string id = userIdByUsernameIndexLocked(wantedName);
        if (!id.empty()) target = findUserLocked(id);
      }
      if (!target || target->bot) {
        status = 404;
        error = "User not found.";
      } else if (isAdminOrAbove(*target) && target->id != user.id &&
                 user.role != "owner") {
        // A non-owner admin must not reset another admin or the
        // owner and take that account over.
        status = 403;
        error = "Only the owner can reset an admin password.";
      } else if (!rateAllow("password-reset-target:" + target->id,
                            10, 3600)) {
        status = 429;
        error = "Too many reset codes for that user.";
      } else {
        targetId = target->id;
        targetName = target->username;
        code = createPasswordResetLocked(user, *target, expiresAt);
        saveDbLocked();
      }
    }
    if (!error.empty()) return featErr(out, status, error);
    auditDetail("password_reset_created",
                "ip=" + req.ip + " admin=" + user.username +
                    " user=" + targetName);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("code", Json::string(code));
    root.set("url", Json::string("/reset-password?code=" + code));
    root.set("expiresAt", Json::number(static_cast<double>(expiresAt)));
    root.set("expires", Json::number(static_cast<double>(expiresAt)));
    Json who = Json::object();
    who.set("id", Json::string(targetId));
    who.set("username", Json::string(targetName));
    root.set("user", who);
    out = jsonResponse(201, root);
    return true;
  }

  // ---- Magic links, admin view ----
  if (route == "/api/admin/magic-links" && method == "GET") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    pruneAuthExtrasLocked();
    Json list = Json::array();
    bool migrated = false;
    for (auto& extra : g_db.extras) {
      if (extra.kind != "magic_link") continue;
      Json data;
      if (!extraData(extra, data)) continue;
      if (data.find("tokenEnc")) {
        // Legacy rows stored a usable token. Drop it.
        jsonRemoveKey(data, "tokenEnc");
        extra.dataJson = jsonStringify(data);
        extra.updated = nowMs();
        migrated = true;
      }
      if (data.getBool("used")) continue;
      const User* target = findUserLocked(extra.ownerId);
      // Metadata only. No token, no URL, no hash leaves the server.
      Json item = Json::object();
      item.set("id", Json::string(extra.id));
      item.set("userId", Json::string(extra.ownerId));
      item.set("username",
               Json::string(target ? target->username : ""));
      item.set("created",
               Json::number(static_cast<double>(extra.created)));
      item.set("expiresAt",
               Json::number(static_cast<double>(data.getInt("expires"))));
      list.arr.push_back(item);
    }
    if (migrated) saveDbLocked();
    Json root = Json::object();
    root.set("links", list);
    root.set("magicLinks", list);
    out = jsonResponse(200, root);
    return true;
  }

  // ---- QR login approve and deny ----
  if ((route == "/api/auth/qr/approve" || route == "/api/auth/qr/deny") &&
      method == "POST") {
    if (!rateAllow("qr-approve:" + user.id, 30, 600))
      return featErr(out, 429, "Slow down a bit.");
    std::string code = normalizeQrCode(body.getStr("code"));
    if (code.size() != 8) return featErr(out, 400, "That code is not valid.");
    std::string codeHash = toHex(sha256(code));
    std::lock_guard<std::mutex> lock(g_dbMutex);
    pruneAuthExtrasLocked();
    for (auto& extra : g_db.extras) {
      if (extra.kind != "qr_login") continue;
      Json data;
      if (!extraData(extra, data)) continue;
      if (!constantTimeEqual(data.getStr("codeHash"), codeHash)) continue;
      if (data.getStr("status") != "pending" ||
          data.getInt("expires") <= nowSec())
        return featErr(out, 400, "That code is no longer valid.");
      bool approve = route == "/api/auth/qr/approve";
      data.set("status", Json::string(approve ? "approved" : "denied"));
      data.set("approvedBy", Json::string(user.id));
      extra.dataJson = jsonStringify(data);
      extra.updated = nowMs();
      saveDbLocked();
      audit(approve ? "qr_approved" : "qr_denied", req.ip, user.username);
      Json root = Json::object();
      root.set("ok", Json::boolean(true));
      root.set("status", Json::string(approve ? "approved" : "denied"));
      out = jsonResponse(200, root);
      return true;
    }
    saveDbLocked();
    return featErr(out, 404, "That code is not valid.");
  }

  // ---- Passkeys ----
  if ((route == "/api/auth/passkey/register/options" ||
       route == "/api/auth/passkeys/register/options") && method == "POST") {
    if (!rateAllow("passkey-reauth:" + user.id, 10, 600))
      return featErr(out, 429, "Slow down a bit.");
    {
      User freshCopy;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        const User* fresh = findUserLocked(user.id);
        if (!fresh) return featErr(out, 401, "Not logged in.");
        freshCopy = *fresh;
      }
      std::string password = body.getStr("password");
      if (password.empty()) password = body.getStr("currentPassword");
      if (!checkPassword(freshCopy, password))
        return featErr(out, 401,
                       "Enter your password to add a passkey.");
    }
    std::string rpId = rpIdFromRequest(req);
    Json exclude = Json::array();
    std::string challenge;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      for (auto& extra : g_db.extras) {
        if (extra.kind != "passkey_credential" || extra.ownerId != user.id)
          continue;
        Json data;
        if (!extraData(extra, data)) continue;
        Json cred = Json::object();
        cred.set("type", Json::string("public-key"));
        cred.set("id", Json::string(data.getStr("credId")));
        exclude.arr.push_back(cred);
      }
      challenge = createPasskeyChallengeLocked(user.id, "register", rpId,
                                               nowMs());
      saveDbLocked();
    }
    Json root = Json::object();
    root.set("challenge", Json::string(challenge));
    Json rp = Json::object();
    rp.set("id", Json::string(rpId));
    rp.set("name", Json::string("Hacko"));
    root.set("rp", rp);
    Json userJson = Json::object();
    userJson.set("id", Json::string(b64UrlEncode(user.id)));
    userJson.set("name", Json::string(user.username));
    userJson.set("displayName", Json::string(
        user.displayName.empty() ? user.username : user.displayName));
    root.set("user", userJson);
    Json params = Json::array();
    Json param = Json::object();
    param.set("type", Json::string("public-key"));
    param.set("alg", Json::number(-7));
    params.arr.push_back(param);
    root.set("pubKeyCredParams", params);
    root.set("timeout", Json::number(300000));
    root.set("attestation", Json::string("none"));
    Json selection = Json::object();
    selection.set("residentKey", Json::string("preferred"));
    selection.set("userVerification", Json::string("preferred"));
    root.set("authenticatorSelection", selection);
    root.set("excludeCredentials", exclude);
    out = jsonResponse(200, root);
    return true;
  }
  if ((route == "/api/auth/passkey/register/verify" ||
       route == "/api/auth/passkeys/register/verify") && method == "POST") {
    Json responseJson;
    std::string claimedCredId;
    if (!normalizePasskeyBody(body, claimedCredId, responseJson))
      return featErr(out, 400, "Passkey reply is not valid.");
    const Json* response = &responseJson;
    std::string clientDataJson, attestationObject;
    if (!b64UrlDecode(response->getStr("clientDataJSON"), clientDataJson) ||
        !b64UrlDecode(response->getStr("attestationObject"),
                      attestationObject))
      return featErr(out, 400, "Passkey reply is not valid.");
    std::string challengeB64;
    if (!parseClientData(clientDataJson, "webauthn.create",
                         originFromRequest(req), challengeB64))
      return featErr(out, 401, "Passkey setup failed.");
    Cbor attestation;
    size_t pos = 0;
    if (!parseCbor(attestationObject, pos, attestation, 0) ||
        attestation.type != Cbor::Map)
      return featErr(out, 400, "Passkey reply is not valid.");
    const Cbor* authDataField = attestation.findText("authData");
    if (!authDataField || authDataField->type != Cbor::Bytes)
      return featErr(out, 400, "Passkey reply is not valid.");
    std::string rpId = rpIdFromRequest(req);
    int flags = 0;
    unsigned long long counter = 0;
    std::string credId, x, y;
    if (!parseAuthData(authDataField->s, rpId, flags, counter, &credId, &x,
                       &y))
      return featErr(out, 401, "Passkey setup failed.");
    std::string name = trim(body.getStr("name", "Passkey"));
    if (name.size() > 80 || hasControl(name, false) || !validUtf8(name))
      return featErr(out, 400, "Name is not valid.");
    std::string credIdB64 = b64UrlEncode(credId);
    std::string claimedId = claimedCredId;
    if (!claimedId.empty() && claimedId != credIdB64)
      return featErr(out, 401, "Passkey setup failed.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    std::string boundUserId;
    long long reauthAt = 0;
    if (!consumePasskeyChallengeLocked(challengeB64, "register", rpId,
                                       boundUserId, &reauthAt) ||
        boundUserId != user.id ||
        !(reauthAt > nowMs() - 5LL * 60 * 1000)) {
      saveDbLocked();
      return featErr(out, 401, "Passkey setup failed.");
    }
    long long count = 0;
    for (auto& extra : g_db.extras) {
      if (extra.kind != "passkey_credential") continue;
      Json data;
      if (extraData(extra, data) && data.getStr("credId") == credIdB64) {
        saveDbLocked();
        return featErr(out, 409, "That passkey is already set up.");
      }
      if (extra.ownerId == user.id) count++;
    }
    if (count >= 20) {
      saveDbLocked();
      return featErr(out, 400, "Too many passkeys.");
    }
    Json data = Json::object();
    data.set("credId", Json::string(credIdB64));
    data.set("name", Json::string(name.empty() ? "Passkey" : name));
    data.set("xEnc", Json::string(encryptField(b64UrlEncode(x))));
    data.set("yEnc", Json::string(encryptField(b64UrlEncode(y))));
    data.set("counter", Json::number(static_cast<double>(counter)));
    data.set("created", Json::number(static_cast<double>(nowMs())));
    data.set("lastUsed", Json::number(0));
    Extra extra;
    extra.id = makeId("x");
    extra.kind = "passkey_credential";
    extra.ownerId = user.id;
    extra.targetId = toHex(sha256(credId)).substr(0, 32);
    extra.dataJson = jsonStringify(data);
    extra.created = extra.updated = nowMs();
    std::string extraId = extra.id;
    g_db.extras.push_back(extra);
    saveDbLocked();
    audit("passkey_registered", req.ip, user.username);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    Json entry = Json::object();
    entry.set("id", Json::string(extraId));
    entry.set("credentialId", Json::string(credIdB64));
    entry.set("name", Json::string(data.getStr("name")));
    entry.set("created", Json::number(static_cast<double>(data.getInt("created"))));
    entry.set("lastUsed", Json::number(0));
    root.set("passkey", entry);
    out = jsonResponse(201, root);
    return true;
  }
  if ((route == "/api/auth/passkey" || route == "/api/auth/passkeys") &&
      method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& extra : g_db.extras) {
      if (extra.kind != "passkey_credential" || extra.ownerId != user.id)
        continue;
      Json data;
      if (!extraData(extra, data)) continue;
      Json entry = Json::object();
      entry.set("id", Json::string(extra.id));
      entry.set("credentialId", Json::string(data.getStr("credId")));
      entry.set("name", Json::string(data.getStr("name", "Passkey")));
      entry.set("created", Json::number(static_cast<double>(
          data.getInt("created", extra.created))));
      entry.set("lastUsed", Json::number(static_cast<double>(
          data.getInt("lastUsed"))));
      list.arr.push_back(entry);
    }
    Json root = Json::object();
    root.set("passkeys", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (((route == "/api/auth/passkey" || route == "/api/auth/passkeys") &&
       method == "DELETE") ||
      (parts.size() == 4 && parts[0] == "api" && parts[1] == "auth" &&
       (parts[2] == "passkey" || parts[2] == "passkeys") &&
       method == "DELETE")) {
    if (!rateAllow("passkey-reauth:" + user.id, 10, 600))
      return featErr(out, 429, "Slow down a bit.");
    {
      User freshCopy;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        const User* fresh = findUserLocked(user.id);
        if (!fresh) return featErr(out, 401, "Not logged in.");
        freshCopy = *fresh;
      }
      std::string password = body.getStr("password");
      if (password.empty()) password = body.getStr("currentPassword");
      if (!checkPassword(freshCopy, password))
        return featErr(out, 401,
                       "Enter your password to remove a passkey.");
    }
    std::string id = parts.size() == 4
        ? parts[3]
        : (query.count("id") ? query.at("id") : body.getStr("id"));
    id = trim(id);
    if (id.empty()) return featErr(out, 400, "Passkey is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    size_t before = g_db.extras.size();
    g_db.extras.erase(
        std::remove_if(g_db.extras.begin(), g_db.extras.end(),
            [&](const Extra& extra) {
              if (extra.kind != "passkey_credential" ||
                  extra.ownerId != user.id)
                return false;
              if (extra.id == id) return true;
              Json data;
              return extraData(extra, data) && data.getStr("credId") == id;
            }),
        g_db.extras.end());
    if (g_db.extras.size() == before)
      return featErr(out, 404, "Passkey not found.");
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }

  // ---- Daily recap ----
  if (route == "/api/v2/recap" && method == "GET") {
    if (!rateAllow("recap:" + user.id, 60, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    long long now = nowMs();
    long long dayAgo = now - 24LL * 3600 * 1000;
    std::vector<std::string> rooms;
    std::map<std::string, std::string> roomNames;
    for (auto& channel : g_db.channels) {
      if (!canSeeChannelLocked(user, channel)) continue;
      rooms.push_back(channel.id);
      roomNames[channel.id] = "#" + channel.name;
    }
    for (auto& other : g_db.users) {
      if (other.id == user.id || other.bot) continue;
      std::string room = dmRoomId(user.id, other.id);
      rooms.push_back(room);
      roomNames[room] = other.displayName.empty() ? other.username
                                                  : other.displayName;
    }
    struct RoomStat {
      long long unread = 0, mentions = 0, recent = 0;
    };
    std::map<std::string, RoomStat> stats;
    std::vector<const Message*> focus;
    Json mentionList = Json::array();
    long long totalUnread = 0, totalMentions = 0, totalRecent = 0;
    std::string needle = "@" + user.username;
    for (auto& room : rooms) {
      long long lastRead = 0;
      auto readIt = g_db.reads.find(user.id);
      if (readIt != g_db.reads.end()) {
        auto roomIt = readIt->second.find(room);
        if (roomIt != readIt->second.end()) lastRead = roomIt->second;
      }
      for (auto& message : g_db.messages) {
        if (message.room != room || message.deleted ||
            message.authorId == user.id)
          continue;
        if (authorHiddenLocked(user.id, message.authorId)) continue;
        bool unread = message.ts > lastRead;
        bool recent = message.ts >= dayAgo;
        if (!unread && !recent) continue;
        if (unread) { stats[room].unread++; totalUnread++; }
        if (recent) { stats[room].recent++; totalRecent++; }
        if (toLower(message.text).find(needle) != std::string::npos) {
          stats[room].mentions++;
          totalMentions++;
          if (mentionList.arr.size() < 20) {
            const User* author = findUserLocked(message.authorId);
            Json entry = Json::object();
            entry.set("messageId", Json::string(message.id));
            entry.set("citation", Json::string(message.id));
            entry.set("room", Json::string(room));
            entry.set("roomName", Json::string(roomNames[room]));
            entry.set("author", Json::string(
                author ? author->displayName : "unknown"));
            entry.set("text", Json::string(message.text.substr(0, 300)));
            entry.set("ts", Json::number(static_cast<double>(message.ts)));
            mentionList.arr.push_back(entry);
          }
        }
        if (!message.text.empty()) focus.push_back(&message);
      }
    }
    std::sort(focus.begin(), focus.end(),
              [](const Message* a, const Message* b) { return a->ts > b->ts; });
    if (focus.size() > 200) focus.resize(200);
    Json summary = summarizeMessagesLocked(focus);
    auto addCitations = [](Json& items) {
      if (items.type != Json::Arr) return;
      for (auto& item : items.arr)
        if (item.type == Json::Obj)
          item.set("citation", Json::string(item.getStr("messageId")));
    };
    Json actionItems = summary.find("actionItems") ? *summary.find("actionItems") : Json::array();
    Json questionItems = summary.find("questionItems") ? *summary.find("questionItems") : Json::array();
    Json decisionItems = summary.find("decisionItems") ? *summary.find("decisionItems") : Json::array();
    addCitations(actionItems);
    addCitations(questionItems);
    addCitations(decisionItems);
    std::vector<std::pair<std::string, RoomStat>> ranked(stats.begin(),
                                                         stats.end());
    std::sort(ranked.begin(), ranked.end(),
              [](const std::pair<std::string, RoomStat>& a,
                 const std::pair<std::string, RoomStat>& b) {
                long long scoreA = a.second.unread * 2 + a.second.mentions * 5 +
                                   a.second.recent;
                long long scoreB = b.second.unread * 2 + b.second.mentions * 5 +
                                   b.second.recent;
                return scoreA > scoreB;
              });
    Json topRooms = Json::array();
    for (size_t i = 0; i < ranked.size() && i < 10; i++) {
      if (ranked[i].second.unread == 0 && ranked[i].second.recent == 0)
        continue;
      Json entry = Json::object();
      entry.set("room", Json::string(ranked[i].first));
      entry.set("name", Json::string(roomNames[ranked[i].first]));
      entry.set("unread", Json::number(static_cast<double>(ranked[i].second.unread)));
      entry.set("mentions", Json::number(static_cast<double>(ranked[i].second.mentions)));
      entry.set("recent", Json::number(static_cast<double>(ranked[i].second.recent)));
      topRooms.arr.push_back(entry);
    }
    Json counts = Json::object();
    counts.set("unread", Json::number(static_cast<double>(totalUnread)));
    counts.set("mentions", Json::number(static_cast<double>(totalMentions)));
    counts.set("recent", Json::number(static_cast<double>(totalRecent)));
    counts.set("rooms", Json::number(static_cast<double>(stats.size())));
    Json root = Json::object();
    root.set("counts", counts);
    root.set("mentions", mentionList);
    root.set("topRooms", topRooms);
    root.set("summary", summary.find("summary") ? *summary.find("summary") : Json::array());
    root.set("actionItems", actionItems);
    root.set("questions", questionItems);
    root.set("decisions", decisionItems);
    Json daily = Json::object();
    daily.set("date", Json::string(dayStringUtc(now)));
    daily.set("counts", counts);
    daily.set("summary", root.find("summary") ? *root.find("summary") : Json::array());
    daily.set("topRooms", topRooms);
    root.set("dailyRecap", daily);
    root.set("generatedAt", Json::number(static_cast<double>(now)));
    out = jsonResponse(200, root);
    return true;
  }

  // ---- Search v2 ----
  if (route == "/api/v2/search" && method == "GET") {
    if (!rateAllow("search-v2:" + user.id, 120, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string rawQuery = query.count("q") ? query.at("q") : "";
    std::string tab = toLower(query.count("tab") ? query.at("tab") : "all");
    std::string sort = toLower(query.count("sort") ? query.at("sort") : "relevance");
    if (rawQuery.size() > 300)
      return featErr(out, 400, "Search is too long.");
    static const char* tabs[] = {"all", "messages", "files", "canvas",
                                 "lists", "people", "channels"};
    bool tabOk = false;
    for (auto* t : tabs) if (tab == t) tabOk = true;
    if (!tabOk) return featErr(out, 400, "Search tab is not valid.");
    if (sort != "relevance" && sort != "date")
      return featErr(out, 400, "Search sort is not valid.");
    // Operators: from:, in:, has:, before:, after:, type:
    std::string fromFilter, inFilter, hasFilter, typeFilter;
    long long before = 0, after = 0;
    std::vector<std::string> terms;
    {
      std::string current;
      bool quoted = false;
      std::vector<std::string> tokens;
      for (char c : rawQuery) {
        if (c == '"') { quoted = !quoted; continue; }
        if (!quoted && (c == ' ' || c == '\t')) {
          if (!current.empty()) tokens.push_back(current);
          current.clear();
        } else current += c;
      }
      if (!current.empty()) tokens.push_back(current);
      auto parseDate = [](const std::string& value) -> long long {
        if (value.empty()) return 0;
        bool numeric = true;
        for (char c : value) if (c < '0' || c > '9') numeric = false;
        if (numeric) {
          long long number = std::strtoll(value.c_str(), nullptr, 10);
          return number < 100000000000LL ? number * 1000 : number;
        }
        std::tm tmv{};
        if (value.size() == 10 &&
            std::sscanf(value.c_str(), "%d-%d-%d", &tmv.tm_year,
                        &tmv.tm_mon, &tmv.tm_mday) == 3) {
          tmv.tm_year -= 1900;
          tmv.tm_mon -= 1;
          return static_cast<long long>(timegm(&tmv)) * 1000;
        }
        return 0;
      };
      for (auto& token : tokens) {
        size_t colon = token.find(':');
        std::string key = colon == std::string::npos
            ? "" : toLower(token.substr(0, colon));
        std::string value = colon == std::string::npos
            ? "" : token.substr(colon + 1);
        if (key == "from") fromFilter = toLower(value);
        else if (key == "in") {
          inFilter = toLower(value);
          if (!inFilter.empty() && inFilter[0] == '#')
            inFilter = inFilter.substr(1);
        } else if (key == "has") hasFilter = toLower(value);
        else if (key == "type") typeFilter = toLower(value);
        else if (key == "before") before = parseDate(value);
        else if (key == "after") after = parseDate(value);
        else terms.push_back(toLower(token));
      }
    }
    if (!hasFilter.empty() && hasFilter != "link" && hasFilter != "file" &&
        hasFilter != "image" && hasFilter != "pin")
      return featErr(out, 400, "Search filter is not valid.");
    struct Hit {
      std::string type, id, title, text, room, author;
      long long ts = 0;
      double score = 0;
    };
    std::vector<Hit> hits;
    std::map<std::string, long long> counts;
    auto scoreText = [&](const std::string& title, const std::string& text) {
      double score = 0;
      std::string lowerTitle = toLower(title);
      std::string lowerText = toLower(text);
      std::string phrase;
      for (size_t i = 0; i < terms.size(); i++) {
        if (i) phrase += " ";
        phrase += terms[i];
      }
      if (!phrase.empty()) {
        if (lowerTitle.find(phrase) != std::string::npos) score += 10;
        if (lowerText.find(phrase) != std::string::npos) score += 5;
      }
      for (auto& term : terms) {
        if (lowerTitle.find(term) != std::string::npos) score += 3;
        size_t pos = 0;
        int found = 0;
        while ((pos = lowerText.find(term, pos)) != std::string::npos &&
               found < 5) {
          score += 1;
          found++;
          pos += term.size();
        }
      }
      return score;
    };
    auto matchesTerms = [&](const std::string& title,
                            const std::string& text) {
      if (terms.empty()) return true;
      std::string haystack = toLower(title + " " + text);
      for (auto& term : terms)
        if (haystack.find(term) == std::string::npos) return false;
      return true;
    };
    std::set<std::string> vocab;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      // Messages.
      for (auto& message : g_db.messages) {
        if (message.deleted) continue;
        if (!canAccessRoomLocked(user, message.room)) continue;
        if (authorHiddenLocked(user.id, message.authorId)) continue;
        for (auto& word : wordTokens(message.text))
          if (word.size() >= 3) vocab.insert(word);
        const User* author = findUserLocked(message.authorId);
        std::string authorName = author ? author->username : "";
        if (!fromFilter.empty() && toLower(authorName) != fromFilter)
          continue;
        if (!inFilter.empty()) {
          const Channel* channel = findChannelLocked(message.room);
          if (!channel || (toLower(channel->name) != inFilter &&
                           channel->id != inFilter))
            continue;
        }
        if (before > 0 && message.ts >= before) continue;
        if (after > 0 && message.ts <= after) continue;
        if (hasFilter == "link" &&
            toLower(message.text).find("http") == std::string::npos)
          continue;
        if (hasFilter == "file" && message.attachments.empty()) continue;
        if (hasFilter == "image") {
          bool anyImage = false;
          for (auto& attachment : message.attachments)
            if (attachment.image) anyImage = true;
          if (!anyImage) continue;
        }
        if (hasFilter == "pin" && !message.pinned) continue;
        std::string attachmentNames;
        for (auto& attachment : message.attachments)
          attachmentNames += " " + attachment.name;
        if (!matchesTerms(authorName, message.text + attachmentNames))
          continue;
        Hit hit;
        hit.type = "message";
        hit.id = message.id;
        hit.title = author ? (author->displayName.empty()
                                  ? author->username : author->displayName)
                           : "unknown";
        hit.text = message.text.substr(0, 500);
        hit.room = message.room;
        hit.author = toLower(authorName);
        hit.ts = message.ts;
        hit.score = scoreText(hit.title, message.text) +
                    (message.pinned ? 2 : 0);
        hits.push_back(hit);
      }
      // Files.
      std::set<std::string> seenFiles;
      for (auto& file : g_db.files) {
        if (!fileAccessLocked(user, file)) continue;
        if (before > 0 && file.created >= before) continue;
        if (after > 0 && file.created <= after) continue;
        if (!matchesTerms(file.name, file.type)) continue;
        std::string room;
        for (auto& message : g_db.messages) {
          if (message.deleted) continue;
          if (!canAccessRoomLocked(user, message.room)) continue;
          for (auto& attachment : message.attachments)
            if (attachment.id == file.id) room = message.room;
        }
        if (!inFilter.empty()) {
          const Channel* channel = findChannelLocked(room);
          if (!channel || (toLower(channel->name) != inFilter &&
                           channel->id != inFilter)) continue;
        }
        Hit hit;
        hit.type = "file";
        hit.id = file.id;
        hit.title = file.name;
        hit.text = file.type;
        hit.room = room;
        const User* uploader = findUserLocked(file.uploaderId);
        hit.author = uploader ? toLower(uploader->username) : "";
        hit.ts = file.created;
        hit.score = scoreText(file.name, file.type);
        hits.push_back(hit);
        seenFiles.insert(file.id);
      }
      // Canvas and list extras.
      for (auto& extra : g_db.extras) {
        bool isCanvas = extra.kind.rfind("canvas_", 0) == 0;
        bool isList = extra.kind.rfind("list_", 0) == 0;
        if (!isCanvas && !isList) continue;
        if (!canReadExtraLocked(user, extra)) continue;
        if (before > 0 && extra.updated >= before) continue;
        if (after > 0 && extra.updated <= after) continue;
        Json data;
        if (!extraData(extra, data)) continue;
        std::string text;
        collectExtraText(data, text, 0);
        std::string title = extraTitleText(data, extra.kind);
        if (!matchesTerms(title, text)) continue;
        Hit hit;
        hit.type = isCanvas ? "canvas" : "list";
        hit.id = extra.id;
        hit.title = title;
        hit.text = text.substr(0, 500);
        hit.room = extra.room;
        hit.ts = extra.updated;
        hit.score = scoreText(title, text);
        hits.push_back(hit);
      }
      // People and channels.
      for (auto& person : g_db.users) {
        if (person.bot) continue;
        for (auto& word : wordTokens(person.username + " " +
                                     person.displayName))
          vocab.insert(word);
        if (!matchesTerms(person.username + " " + person.displayName,
                          person.bio))
          continue;
        Hit hit;
        hit.type = "person";
        hit.id = person.id;
        hit.title = person.displayName.empty() ? person.username
                                               : person.displayName;
        hit.text = "@" + person.username +
                   (person.bio.empty() ? "" : " " + person.bio);
        hit.ts = person.lastSeen;
        hit.score = scoreText(hit.title, hit.text);
        hits.push_back(hit);
      }
      for (auto& channel : g_db.channels) {
        if (!canSeeChannelLocked(user, channel)) continue;
        vocab.insert(toLower(channel.name));
        if (!inFilter.empty() && toLower(channel.name) != inFilter &&
            channel.id != inFilter)
          continue;
        if (!matchesTerms(channel.name,
                          channel.topic + " " + channel.description))
          continue;
        Hit hit;
        hit.type = "channel";
        hit.id = channel.id;
        hit.title = "#" + channel.name;
        hit.text = channel.topic;
        hit.room = channel.id;
        hit.ts = channel.created;
        hit.score = scoreText(channel.name, hit.text);
        hits.push_back(hit);
      }
    }
    for (auto& hit : hits) counts[hit.type]++;
    std::vector<Hit> filtered;
    for (auto& hit : hits) {
      if (tab == "messages" && hit.type != "message") continue;
      if (tab == "files" && hit.type != "file") continue;
      if (tab == "canvas" && hit.type != "canvas") continue;
      if (tab == "lists" && hit.type != "list") continue;
      if (tab == "people" && hit.type != "person") continue;
      if (tab == "channels" && hit.type != "channel") continue;
      if (!hasFilter.empty() && hit.type != "message") continue;
      if (!fromFilter.empty() &&
          ((hit.type != "message" && hit.type != "file") ||
           hit.author != fromFilter))
        continue;
      if (!inFilter.empty() && hit.type == "person") continue;
      if (!typeFilter.empty()) {
        std::string wanted = typeFilter;
        if (wanted == "messages") wanted = "message";
        if (wanted == "files") wanted = "file";
        if (wanted == "lists") wanted = "list";
        if (wanted == "people") wanted = "person";
        if (wanted == "channels") wanted = "channel";
        if (hit.type != wanted) continue;
      }
      filtered.push_back(hit);
    }
    std::sort(filtered.begin(), filtered.end(),
              [&](const Hit& a, const Hit& b) {
                if (sort == "date") return a.ts > b.ts;
                if (a.score != b.score) return a.score > b.score;
                return a.ts > b.ts;
              });
    if (filtered.size() > 50) filtered.resize(50);
    Json results = Json::array();
    for (auto& hit : filtered) {
      Json entry = Json::object();
      entry.set("type", Json::string(hit.type));
      entry.set("id", Json::string(hit.id));
      entry.set("title", Json::string(hit.title));
      entry.set("text", Json::string(hit.text));
      entry.set("room", Json::string(hit.room));
      entry.set("ts", Json::number(static_cast<double>(hit.ts)));
      entry.set("score", Json::number(hit.score));
      entry.set("citation", Json::string(hit.id));
      results.arr.push_back(entry);
    }
    Json countsJson = Json::object();
    countsJson.set("messages", Json::number(static_cast<double>(counts["message"])));
    countsJson.set("files", Json::number(static_cast<double>(counts["file"])));
    countsJson.set("canvas", Json::number(static_cast<double>(counts["canvas"])));
    countsJson.set("lists", Json::number(static_cast<double>(counts["list"])));
    countsJson.set("people", Json::number(static_cast<double>(counts["person"])));
    countsJson.set("channels", Json::number(static_cast<double>(counts["channel"])));
    countsJson.set("total", Json::number(static_cast<double>(hits.size())));
    Json root = Json::object();
    root.set("results", results);
    root.set("counts", countsJson);
    // Spelling suggestion from words the user can already see.
    Json suggestion;
    if (filtered.size() < 3 && !terms.empty()) {
      std::vector<std::string> corrected = terms;
      bool changed = false;
      for (size_t i = 0; i < terms.size(); i++) {
        if (vocab.count(terms[i])) continue;
        int best = 100;
        std::string bestWord;
        int limit = terms[i].size() <= 4 ? 1 : 2;
        for (auto& word : vocab) {
          if (std::abs(static_cast<int>(word.size()) -
                       static_cast<int>(terms[i].size())) > limit)
            continue;
          int distance = editDistance(terms[i], word);
          if (distance < best) { best = distance; bestWord = word; }
        }
        if (best <= limit && !bestWord.empty()) {
          corrected[i] = bestWord;
          changed = true;
        }
      }
      if (changed) {
        std::string joined;
        for (size_t i = 0; i < corrected.size(); i++) {
          if (i) joined += " ";
          joined += corrected[i];
        }
        suggestion = Json::string(joined);
      }
    }
    root.set("suggestion", suggestion);
    out = jsonResponse(200, root);
    return true;
  }

  // ---- Translate and writing help (local rules only) ----
  if (route == "/api/v2/translate" && method == "POST") {
    std::string text = body.getStr("text");
    std::string target = toLower(trim(body.getStr("target", "es")));
    std::string source = toLower(trim(body.getStr("source")));
    if (text.empty() || text.size() > 2000 || hasControl(text, true) ||
        !validUtf8(text))
      return featErr(out, 400, "Text is not valid.");
    if (target != "en" && target != "es" && target != "fr" && target != "de")
      return featErr(out, 400, "Language is not supported. Use en, es, fr or de.");
    if (!source.empty() && source != "en" && source != "es" &&
        source != "fr" && source != "de")
      return featErr(out, 400, "Language is not supported. Use en, es, fr or de.");
    if (source.empty()) {
      if (target != "en") source = "en";
      else {
        // Pick the language with the most dictionary hits.
        int bestHits = -1;
        source = "es";
        for (const char* lang : {"es", "fr", "de"}) {
          int hitsCount = 0;
          for (auto& word : wordTokens(text)) {
            std::string translated;
            if (translateWord(word, lang, "en", translated)) hitsCount++;
          }
          if (hitsCount > bestHits) { bestHits = hitsCount; source = lang; }
        }
      }
    }
    long long totalWords = 0, translatedWords = 0;
    std::string working = text;
    std::vector<std::string> placeholders;
    // Phrases first, longest match wins.
    {
      std::vector<std::string> phrases;
      const auto& dict = translateDict();
      if (source == "en") {
        auto lang = dict.find(target);
        if (lang != dict.end())
          for (auto& kv : lang->second)
            if (kv.first.find(' ') != std::string::npos)
              phrases.push_back(kv.first);
      } else {
        auto lang = dict.find(source);
        if (lang != dict.end())
          for (auto& kv : lang->second)
            if (kv.second.find(' ') != std::string::npos)
              phrases.push_back(kv.second);
      }
      std::sort(phrases.begin(), phrases.end(),
                [](const std::string& a, const std::string& b) {
                  return a.size() > b.size();
                });
      for (auto& phrase : phrases) {
        std::string lowerWorking = toLower(working);
        size_t pos = 0;
        while ((pos = lowerWorking.find(phrase, pos)) != std::string::npos) {
          bool leftOk = pos == 0 ||
              !(lowerWorking[pos - 1] >= 'a' && lowerWorking[pos - 1] <= 'z');
          size_t end = pos + phrase.size();
          bool rightOk = end >= lowerWorking.size() ||
              !(lowerWorking[end] >= 'a' && lowerWorking[end] <= 'z');
          if (!leftOk || !rightOk) { pos = end; continue; }
          std::string translated;
          bool ok = false;
          if (source == "en") {
            auto lang = dict.find(target);
            if (lang != dict.end()) {
              auto it = lang->second.find(phrase);
              if (it != lang->second.end()) {
                translated = it->second;
                ok = true;
              }
            }
          } else if (target == "en") {
            auto lang = dict.find(source);
            if (lang != dict.end())
              for (auto& kv : lang->second)
                if (kv.second == phrase) { translated = kv.first; ok = true; }
          } else {
            std::string english;
            auto lang = dict.find(source);
            if (lang != dict.end())
              for (auto& kv : lang->second)
                if (kv.second == phrase) english = kv.first;
            ok = !english.empty() &&
                 translateWord(english, "en", target, translated);
          }
          if (!ok) { pos = end; continue; }
          bool capital = working[pos] >= 'A' && working[pos] <= 'Z';
          if (capital) translated = capitalizeFirst(translated);
          std::string marker = "\x01" + std::to_string(placeholders.size()) + "\x02";
          placeholders.push_back(translated);
          long long phraseWords =
              static_cast<long long>(wordTokens(phrase).size());
          totalWords += phraseWords;
          translatedWords += phraseWords;
          working.replace(pos, phrase.size(), marker);
          lowerWorking = toLower(working);
          pos += marker.size();
        }
      }
    }
    std::string result;
    size_t i = 0;
    while (i < working.size()) {
      char c = working[i];
      bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
      if (!alpha) { result += c; i++; continue; }
      size_t start = i;
      while (i < working.size() &&
             ((working[i] >= 'a' && working[i] <= 'z') ||
              (working[i] >= 'A' && working[i] <= 'Z') ||
              working[i] == '\''))
        i++;
      std::string word = working.substr(start, i - start);
      std::string lower = toLower(word);
      totalWords++;
      std::string translated;
      if (translateWord(lower, source, target, translated)) {
        translatedWords++;
        bool capital = word[0] >= 'A' && word[0] <= 'Z';
        result += capital ? capitalizeFirst(translated) : translated;
      } else {
        result += word;
      }
    }
    for (size_t k = 0; k < placeholders.size(); k++) {
      std::string marker = "\x01" + std::to_string(k) + "\x02";
      size_t pos = result.find(marker);
      if (pos != std::string::npos)
        result.replace(pos, marker.size(), placeholders[k]);
    }
    double coverage = totalWords > 0
        ? static_cast<double>(translatedWords) / totalWords : 0;
    Json root = Json::object();
    root.set("text", Json::string(text));
    root.set("translated", Json::string(result));
    root.set("source", Json::string(source));
    root.set("target", Json::string(target));
    root.set("coverage", Json::number(coverage));
    root.set("note", Json::string(
        "Local dictionary only. Unknown words are left as they are."));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/v2/write-help" && method == "POST") {
    std::string text = trim(body.getStr("text"));
    std::string tone = toLower(trim(body.getStr("tone", "clear")));
    if (text.empty() || text.size() > 4000 || hasControl(text, true) ||
        !validUtf8(text))
      return featErr(out, 400, "Text is not valid.");
    if (tone != "clear" && tone != "friendly" && tone != "formal" &&
        tone != "short")
      return featErr(out, 400, "Tone is not valid.");
    Json suggestions = Json::array();
    std::string result;
    bool lastSpace = false;
    for (char c : text) {
      if (c == ' ' || c == '\t') {
        if (!lastSpace) result += ' ';
        lastSpace = true;
      } else {
        result += c;
        lastSpace = false;
      }
    }
    result = trim(result);
    auto replacePhrase = [&](const std::string& from,
                             const std::string& to) {
      std::string lower = toLower(result);
      size_t pos = 0;
      while ((pos = lower.find(from, pos)) != std::string::npos) {
        bool capital = result[pos] >= 'A' && result[pos] <= 'Z';
        std::string replacement = capital ? capitalizeFirst(to) : to;
        result.replace(pos, from.size(), replacement);
        lower = toLower(result);
        pos += replacement.size();
      }
    };
    if (tone == "formal" || tone == "clear") {
      replacePhrase("can't", "cannot");
      replacePhrase("won't", "will not");
      replacePhrase("don't", "do not");
      replacePhrase("doesn't", "does not");
      replacePhrase("it's", "it is");
      replacePhrase("i'm", "I am");
      replacePhrase("we're", "we are");
      replacePhrase("thanks", "thank you");
      replacePhrase("utilize", "use");
      replacePhrase("approximately", "about");
    }
    if (tone == "formal") {
      replacePhrase("hi ", "Hello ");
      replacePhrase("hey ", "Hello ");
      replacePhrase("gonna", "going to");
      replacePhrase("wanna", "want to");
    }
    if (tone == "short") {
      replacePhrase("in order to", "to");
      replacePhrase("due to the fact that", "because");
      replacePhrase("at this point in time", "now");
      replacePhrase("a lot of", "many");
      for (const char* filler : {" just", " really", " very", " actually",
                                 " basically", " literally"})
        replacePhrase(filler, "");
      suggestions.arr.push_back(Json::string(
          "Filler words were removed. Check the meaning still reads right."));
    }
    if (tone == "friendly") {
      if (toLower(result).rfind("hi ", 0) == 0)
        result = "Hi there, " + result.substr(3);
      std::string lower = toLower(result);
      if ((lower.find("please") != std::string::npos ||
           lower.find("can you") != std::string::npos) &&
          lower.find("thank") == std::string::npos) {
        if (!result.empty() && result.back() != '.' &&
            result.back() != '!' && result.back() != '?')
          result += '.';
        result += " Thanks!";
        suggestions.arr.push_back(Json::string("Added a short thanks."));
      }
    }
    // Sentence case and spacing around punctuation.
    std::string cleaned;
    bool sentenceStart = true;
    for (size_t k = 0; k < result.size(); k++) {
      char c = result[k];
      if (sentenceStart && c >= 'a' && c <= 'z')
        c = static_cast<char>(c - 'a' + 'A');
      if (c == ' ' && k + 1 < result.size() &&
          (result[k + 1] == '.' || result[k + 1] == ',' ||
           result[k + 1] == '!' || result[k + 1] == '?'))
        continue;
      cleaned += c;
      if (c == '.' || c == '!' || c == '?') sentenceStart = true;
      else if (c != ' ') sentenceStart = false;
    }
    result = trim(cleaned);
    replacePhrase(" i ", " I ");
    if (result.rfind("i ", 0) == 0) result = "I " + result.substr(2);
    long long words = static_cast<long long>(wordTokens(result).size());
    if (words > 3 && !result.empty() && result.back() != '.' &&
        result.back() != '!' && result.back() != '?') {
      result += '.';
      suggestions.arr.push_back(Json::string("Added ending punctuation."));
    }
    // Long sentence hint.
    size_t sentenceWords = 0;
    bool longSentence = false;
    for (auto& word : wordTokens(result)) {
      (void)word;
      sentenceWords++;
    }
    if (sentenceWords > 30 &&
        result.find(". ") == std::string::npos)
      longSentence = true;
    if (longSentence)
      suggestions.arr.push_back(Json::string(
          "This is one long sentence. Splitting it may read clearer."));
    if (tone == "clear")
      suggestions.arr.push_back(Json::string(
          "Lead with the main point, then the detail."));
    Json root = Json::object();
    root.set("text", Json::string(result));
    root.set("tone", Json::string(tone));
    root.set("suggestions", suggestions);
    out = jsonResponse(200, root);
    return true;
  }

  // ---- Admin analytics CSV, bulk actions, auth policy, audit ----
  if (route == "/api/admin/analytics.csv" && method == "GET") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    std::string csv = "section,name,value\n";
    std::lock_guard<std::mutex> lock(g_dbMutex);
    long long users = 0, messages = 0;
    for (auto& person : g_db.users) if (!person.bot) users++;
    std::map<std::string, long long> byDay, byChannel, byUser;
    for (auto& message : g_db.messages) {
      if (message.deleted) continue;
      if (message.room.rfind("dm.", 0) == 0) continue;
      messages++;
      byDay[dayStringUtc(message.ts)]++;
      byChannel[message.room]++;
      byUser[message.authorId]++;
    }
    auto addRow = [&](const std::string& section, const std::string& name,
                      long long value) {
      csv += csvEscape(section) + "," + csvEscape(name) + "," +
             std::to_string(value) + "\n";
    };
    addRow("totals", "users", users);
    addRow("totals", "channels",
           static_cast<long long>(g_db.channels.size()));
    addRow("totals", "messages", messages);
    addRow("totals", "files", static_cast<long long>(g_db.files.size()));
    long long now = nowMs();
    for (int i = 13; i >= 0; i--) {
      std::string day = dayStringUtc(now - i * 24LL * 3600 * 1000);
      addRow("messages_by_day", day, byDay[day]);
    }
    auto topRows = [&](const std::string& section,
                       const std::map<std::string, long long>& counts,
                       bool channelNames) {
      std::vector<std::pair<std::string, long long>> sorted(counts.begin(),
                                                            counts.end());
      std::sort(sorted.begin(), sorted.end(),
                [](const std::pair<std::string, long long>& a,
                   const std::pair<std::string, long long>& b) {
                  return a.second > b.second;
                });
      for (size_t i = 0; i < sorted.size() && i < 20; i++) {
        std::string name = sorted[i].first;
        if (channelNames) {
          const Channel* channel = findChannelLocked(name);
          if (channel) name = channel->name;
        } else {
          const User* author = findUserLocked(name);
          if (author) name = author->username;
        }
        addRow(section, name, sorted[i].second);
      }
    };
    topRows("top_channels", byChannel, true);
    topRows("top_users", byUser, false);
    out.status = 200;
    out.body = csv;
    out.contentType = "text/csv; charset=utf-8";
    out.headers = {{"Content-Disposition",
                    "attachment; filename=\"hacko-analytics.csv\""}};
    return true;
  }
  if (route == "/api/admin/bulk" && method == "POST") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    std::string action = trim(body.getStr("action"));
    const Json* ids = body.find("ids");
    if (!ids || ids->type != Json::Arr || ids->arr.size() > 200)
      return featErr(out, 400, "Ids are not valid.");
    static const char* actions[] = {"deactivate_users", "activate_users",
                                    "archive_channels",
                                    "unarchive_channels",
                                    "reset_password", "delete_extra"};
    bool actionOk = false;
    for (auto* a : actions) if (action == a) actionOk = true;
    if (!actionOk) return featErr(out, 400, "Action is not valid.");
    Json results = Json::array();
    long long changed = 0;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      for (auto& idValue : ids->arr) {
        Json entry = Json::object();
        std::string id = idValue.type == Json::Str ? idValue.str : "";
        entry.set("id", Json::string(id));
        bool ok = false;
        std::string error;
        if (action == "reset_password") {
          const User* target = findUserLocked(id);
          if (!target || target->bot) error = "User not found.";
          else if (isAdminOrAbove(*target) && target->id != user.id &&
                   user.role != "owner")
            error = "Only the owner can reset an admin password.";
          else {
            long long expiresAt = 0;
            std::string code =
                createPasswordResetLocked(user, *target, expiresAt);
            entry.set("code", Json::string(code));
            entry.set("url",
                      Json::string("/reset-password?code=" + code));
            entry.set("expiresAt",
                      Json::number(static_cast<double>(expiresAt)));
            ok = true;
          }
        } else if (action == "delete_extra") {
          Extra* item = nullptr;
          for (auto& extra : g_db.extras)
            if (extra.id == id) item = &extra;
          if (!item) error = "Item not found.";
          else if (!isOwner(user)) {
            std::string ownerId;
            for (auto& candidate : g_db.users)
              if (!candidate.bot && candidate.role == "owner")
                ownerId = candidate.id;
            bool protectedKind = extraOwnerOnlyKind(item->kind) ||
                extraScope(item->kind) == 4 ||
                extraScope(item->kind) == 1 ||
                item->kind == "api_token" ||
                item->kind == "password_reset" ||
                item->kind == "bulk_action" ||
                item->kind.rfind("audit", 0) == 0;
            if (protectedKind || item->ownerId == ownerId)
              error = "Only the owner can delete that item.";
            else if (!canModifyExtraLocked(user, *item, true))
              error = "You cannot do that.";
          }
          if (error.empty()) {
            g_db.extras.erase(std::remove_if(
                g_db.extras.begin(), g_db.extras.end(),
                [&](const Extra& e) { return e.id == id; }),
                g_db.extras.end());
            ok = true;
          }
        } else if (action == "deactivate_users" ||
                   action == "activate_users") {
          User* target = findUserMutLocked(id);
          if (!target || target->bot) error = "User not found.";
          else if (action == "deactivate_users" &&
                   (id == user.id || target->role == "owner" ||
                    (!isOwner(user) && isAdminOrAbove(*target))))
            error = "You cannot deactivate yourself or an admin.";
          else {
            target->banned = action == "deactivate_users";
            if (target->banned) revokeUserAccessLocked(id);
            ok = true;
          }
        } else {
          Channel* channel = findChannelMutLocked(id);
          if (!channel) error = "Channel not found.";
          else if (channel->isPrivate && !isOwner(user) &&
                   !containsId(channel->members, user.id))
            error = "Only channel members or the owner can do that "
                    "to a private channel.";
          else {
            channel->archived = action == "archive_channels";
            ok = true;
          }
        }
        entry.set("ok", Json::boolean(ok));
        if (!error.empty()) entry.set("error", Json::string(error));
        if (ok) changed++;
        results.arr.push_back(entry);
      }
      queueAuditEventLocked("bulk_" + action, user.id,
                            "changed=" + std::to_string(changed));
      saveDbLocked();
    }
    audit("bulk_" + action, req.ip, user.username);
    broadcast("users_updated", Json::object(), nullptr);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("action", Json::string(action));
    root.set("changed", Json::number(static_cast<double>(changed)));
    root.set("results", results);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/auth-policy" && method == "GET") {
    if (!isOwner(user))
      return featErr(out, 403, "Workspace owner only.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json policy = authPolicyJson(loadAuthPolicyLocked());
    Json root = policy;
    root.set("policy", policy);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/auth-policy" &&
      (method == "PATCH" || method == "POST" || method == "PUT")) {
    if (!isOwner(user))
      return featErr(out, 403, "Workspace owner only.");
    const Json* source = body.find("policy");
    const Json& fields = source && source->type == Json::Obj ? *source : body;
    std::lock_guard<std::mutex> lock(g_dbMutex);
    AuthPolicy policy = loadAuthPolicyLocked();
    if (fields.find("require2fa")) {
      if (fields.find("require2fa")->type != Json::Bool)
        return featErr(out, 400, "Policy is not valid.");
      policy.require2fa = fields.getBool("require2fa");
    }
    if (fields.find("sessionDays")) {
      long long value = fields.getInt("sessionDays", -1);
      if (fields.find("sessionDays")->type != Json::Num || value < 0 ||
          value > 365)
        return featErr(out, 400, "Session days must be 0 to 365.");
      policy.sessionDays = value;
    }
    if (fields.find("passwordExpiryDays")) {
      long long value = fields.getInt("passwordExpiryDays", -1);
      if (fields.find("passwordExpiryDays")->type != Json::Num ||
          value < 0 || value > 3650)
        return featErr(out, 400, "Password expiry days must be 0 to 3650.");
      policy.passwordExpiryDays = value;
    }
    if (fields.find("approvedDomains")) {
      policy.approvedDomains = policyStringList(fields, "approvedDomains");
      for (auto& domain : policy.approvedDomains) {
        if (domain.empty() || domain.size() > 253 ||
            domain.find('.') == std::string::npos ||
            domain.find('@') != std::string::npos ||
            domain.find(' ') != std::string::npos)
          return featErr(out, 400, "Approved domain is not valid.");
      }
    }
    if (fields.find("fileTypes")) {
      policy.fileTypes = policyStringList(fields, "fileTypes");
      for (auto& type : policy.fileTypes) {
        if (!type.empty() && type[0] == '.') type = type.substr(1);
        if (type.empty() || type.size() > 10)
          return featErr(out, 400, "File type is not valid.");
        for (char c : type) {
          bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
          if (!ok) return featErr(out, 400, "File type is not valid.");
        }
      }
    }
    Json data = authPolicyJson(policy);
    Extra* existing = nullptr;
    for (auto& extra : g_db.extras)
      if (extra.kind == "auth_policy" &&
          (!existing || extra.updated >= existing->updated))
        existing = &extra;
    if (existing) {
      existing->ownerId = user.id;
      existing->dataJson = jsonStringify(data);
      existing->updated = nowMs();
    } else {
      Extra extra;
      extra.id = makeId("x");
      extra.kind = "auth_policy";
      extra.ownerId = user.id;
      extra.targetId = "default";
      extra.dataJson = jsonStringify(data);
      extra.created = extra.updated = nowMs();
      g_db.extras.push_back(extra);
    }
    queueAuditEventLocked("auth_policy_updated", user.id,
                          "user=" + user.username);
    saveDbLocked();
    audit("auth_policy_updated", req.ip, user.username);
    Json root = data;
    root.set("ok", Json::boolean(true));
    root.set("policy", data);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/audit-stream" && method == "GET") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    Json events = Json::array();
    {
      std::lock_guard<std::mutex> lock(g_logMutex);
      for (auto& event : g_auditRing) {
        Json entry = Json::object();
        entry.set("ts", Json::number(static_cast<double>(event.ts)));
        entry.set("event", Json::string(event.event));
        entry.set("detail", Json::string(event.detail));
        events.arr.push_back(entry);
      }
    }
    bool webhookConfigured = false;
    std::string webhookHost;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      for (auto& extra : g_db.extras) {
        if (extra.kind == "audit_event") {
          Json data;
          if (!extraData(extra, data)) continue;
          Json entry = Json::object();
          entry.set("id", Json::string(extra.id));
          entry.set("ts", Json::number(static_cast<double>(
              data.getInt("ts", extra.created))));
          entry.set("event", Json::string(data.getStr("event")));
          entry.set("actorId", Json::string(data.getStr("actorId")));
          entry.set("detail", Json::string(data.getStr("detail")));
          events.arr.push_back(entry);
        }
        if (extra.kind == "audit_stream") {
          Json data;
          if (!extraData(extra, data)) continue;
          std::string url = data.getStr("url", data.getStr("webhookUrl"));
          hc::Url parsed;
          if (!url.empty() && hc::parseUrl(url, parsed) &&
              parsed.scheme == "https") {
            webhookConfigured = true;
            webhookHost = parsed.host;
          }
        }
      }
    }
    std::sort(events.arr.begin(), events.arr.end(),
              [](const Json& a, const Json& b) {
                return a.getInt("ts") < b.getInt("ts");
              });
    if (events.arr.size() > 500)
      events.arr.erase(events.arr.begin(),
                       events.arr.end() - 500);
    Json root = Json::object();
    root.set("events", events);
    root.set("webhookConfigured", Json::boolean(webhookConfigured));
    root.set("webhookHost", Json::string(webhookHost));
    out = jsonResponse(200, root);
    return true;
  }

  // ---- Workflows v2 ----
  if (route == "/api/workflows/v2/run" && method == "POST") {
    if (!rateAllow("workflow-v2:" + user.id, 60, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string workflowId = trim(body.getStr(
        "workflowId", body.getStr("id")));
    std::string room = trim(body.getStr("room"));
    Json trigger = Json::object();
    const Json* triggerField = body.find("trigger");
    if (triggerField && triggerField->type == Json::Obj)
      trigger = *triggerField;
    std::string triggerType = trigger.getStr("type", "manual");
    if (triggerType != "manual" && triggerType != "form" &&
        triggerType != "reaction" && triggerType != "schedule" &&
        triggerType != "keyword")
      return featErr(out, 400, "Trigger type is not valid.");
    if (!room.empty() && !validRoomId(room))
      return featErr(out, 400, "Room is not valid.");
    std::vector<GeneratedMsg> generated;
    int ran = 0;
    bool skipped = false;
    std::string historyId;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      Extra workflow;
      bool found = false;
      if (!workflowId.empty()) {
        for (auto& extra : g_db.extras)
          if (extra.id == workflowId && extra.kind == "workflow") {
            workflow = extra;
            found = true;
          }
        if (!found) return featErr(out, 404, "Workflow not found.");
        bool granted = workflow.ownerId == user.id || isModOrAbove(user);
        bool hasPermissionRule = false;
        for (auto& extra : g_db.extras) {
          if (extra.kind != "workflow_permission") continue;
          Json data;
          if (!extraData(extra, data)) continue;
          std::string target = extra.targetId.empty()
              ? data.getStr("workflowId") : extra.targetId;
          if (target != workflowId) continue;
          hasPermissionRule = true;
          if (data.getStr("userId") == user.id) granted = true;
          const Json* users = data.find("users");
          if (users && users->type == Json::Arr)
            for (auto& entry : users->arr)
              if (entry.type == Json::Str && entry.str == user.id)
                granted = true;
          std::string role = data.getStr("role");
          if (role == "member" || (role == "mod" && isModOrAbove(user)) ||
              (role == "admin" && isAdminOrAbove(user)))
            granted = true;
        }
        (void)hasPermissionRule;
        if (!granted)
          return featErr(out, 403,
                         "Only the workflow creator, a mod or a granted user can run it.");
      } else {
        const Json* workflowField = body.find("workflow");
        if (!workflowField || workflowField->type != Json::Obj)
          return featErr(out, 400, "Workflow is required.");
        if (!validExtraDataObject(*workflowField))
          return featErr(out, 400, "Workflow is not valid.");
        workflow.id = makeId("wf");
        workflow.kind = "workflow";
        workflow.ownerId = user.id;
        workflow.room = room;
        workflow.dataJson = jsonStringify(*workflowField);
        workflow.created = workflow.updated = nowMs();
      }
      std::string effectiveRoom = !room.empty() ? room : workflow.room;
      if (!effectiveRoom.empty() &&
          !canAccessRoomLocked(user, effectiveRoom) &&
          !isModOrAbove(user))
        return featErr(out, 403, "No access to that room.");
      const User* fresh = findUserLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      std::string error;
      if (!runWorkflowV2Locked(workflow, *fresh, trigger, room, generated,
                               ran, skipped, error, historyId))
        return featErr(out, 400, error);
      if (!workflowId.empty())
        g_workflowLastRunAt[workflow.id] = nowMs();
      saveDbLocked();
    }
    for (auto& message : generated) {
      Json data = Json::object();
      data.set("message", message.decorated);
      broadcastToRoom("message", data, message.room);
    }
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("ran", Json::number(ran));
    root.set("skipped", Json::boolean(skipped));
    if (skipped) root.set("reason", Json::string("Condition not met."));
    root.set("historyId", Json::string(historyId));
    root.set("runId", Json::string(historyId));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/workflows/v2/trigger" && method == "POST") {
    if (!rateAllow("workflow-trigger:" + user.id, 30, 60) ||
        !rateAllow("workflow-trigger-ip:" + clientIp(req), 60, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string type = trim(body.getStr("type", "reaction"));
    if (type != "reaction" && type != "keyword")
      return featErr(out, 400, "Trigger type is not valid.");
    std::string emoji = body.getStr("emoji");
    std::string messageId = trim(body.getStr("messageId"));
    std::vector<GeneratedMsg> generated;
    Json runs = Json::array();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Message* message = nullptr;
      for (auto& candidate : g_db.messages)
        if (candidate.id == messageId && !candidate.deleted)
          message = &candidate;
      if (!message || !canAccessRoomLocked(user, message->room))
        return featErr(out, 404, "Message not found.");
      std::string bodyRoom = trim(body.getStr("room"));
      if (!bodyRoom.empty() && bodyRoom != message->room)
        return featErr(out, 403, "That message is not in that channel.");
      if (!isJoinedRoomLocked(user, message->room))
        return featErr(out, 403, "No access to that channel.");
      if (type == "reaction") {
        auto reactionIt = message->reactions.find(emoji);
        if (emoji.empty() || reactionIt == message->reactions.end() ||
            !containsId(reactionIt->second, user.id))
          return featErr(out, 403, "React to the message first.");
      }
      std::string room = message->room;
      std::string messageText = message->text;
      std::string authorId = message->authorId;
      std::vector<Extra> matching;
      for (auto& extra : g_db.extras) {
        if (extra.kind != "workflow" || extra.room != room) continue;
        Json data;
        if (!extraData(extra, data)) continue;
        std::string workflowTrigger;
        std::string workflowEmoji;
        std::string keyword;
        const Json* triggerField = data.find("trigger");
        if (triggerField && triggerField->type == Json::Obj) {
          workflowTrigger = triggerField->getStr("type");
          workflowEmoji = triggerField->getStr("emoji");
          keyword = triggerField->getStr("keyword");
        }
        if (workflowTrigger.empty())
          workflowTrigger = data.getStr("triggerType", data.getStr("trigger"));
        if (workflowEmoji.empty())
          workflowEmoji = data.getStr("emoji", data.getStr("triggerEmoji"));
        if (keyword.empty())
          keyword = data.getStr("keyword", data.getStr("triggerKeyword"));
        if (type == "reaction") {
          if (workflowTrigger != "reaction") continue;
          if (!workflowEmoji.empty() && workflowEmoji != emoji) continue;
        } else {
          if (workflowTrigger != "keyword") continue;
          if (keyword.empty() ||
              toLower(messageText).find(toLower(keyword)) ==
                  std::string::npos)
            continue;
        }
        matching.push_back(extra);
        if (matching.size() >= 5) break;
      }
      for (auto& workflow : matching) {
        const User* owner = findUserLocked(workflow.ownerId);
        if (!owner || owner->bot || owner->banned ||
            !canAccessRoomLocked(*owner, room)) continue;
        Json trigger = Json::object();
        trigger.set("type", Json::string(type));
        Json values = Json::object();
        values.set("emoji", Json::string(emoji));
        values.set("messageId", Json::string(messageId));
        values.set("message", Json::string(messageText));
        values.set("text", Json::string(messageText));
        values.set("authorId", Json::string(authorId));
        values.set("room", Json::string(room));
        trigger.set("values", values);
        int ran = 0;
        bool skipped = false;
        std::string error, historyId;
        bool ok = runWorkflowV2Locked(workflow, *owner, trigger, room,
                                      generated, ran, skipped, error,
                                      historyId);
        Json entry = Json::object();
        entry.set("workflowId", Json::string(workflow.id));
        entry.set("ok", Json::boolean(ok));
        entry.set("ran", Json::number(ran));
        entry.set("skipped", Json::boolean(skipped));
        entry.set("historyId", Json::string(historyId));
        if (!ok) entry.set("error", Json::string(error));
        runs.arr.push_back(entry);
      }
      saveDbLocked();
    }
    for (auto& message : generated) {
      Json data = Json::object();
      data.set("message", message.decorated);
      broadcastToRoom("message", data, message.room);
    }
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("runs", runs);
    root.set("ran", Json::number(static_cast<double>(runs.arr.size())));
    out = jsonResponse(200, root);
    return true;
  }

  // ---- App actions ----
  if (route == "/api/apps/action" && method == "POST") {
    if (!rateAllow("apps-action:" + user.id, 120, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string appId = trim(body.getStr("appId"));
    std::string actionId = trim(body.getStr("actionId"));
    std::string room = trim(body.getStr("room"));
    if (appId.empty() || appId.size() > 128 || actionId.size() > 128 ||
        hasControl(appId, false) || hasControl(actionId, false))
      return featErr(out, 400, "App action is not valid.");
    if (!room.empty() && !validRoomId(room))
      return featErr(out, 400, "Room is not valid.");
    Json payload = Json::object();
    const Json* payloadField = body.find("payload");
    if (payloadField) {
      if (!validExtraValue(*payloadField, 1) ||
          jsonStringify(*payloadField).size() > 8000)
        return featErr(out, 400, "Payload is not valid.");
      payload = *payloadField;
    }
    std::string recordId;
    Json botDecorated;
    std::string botRoom;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!room.empty() && !isJoinedRoomLocked(user, room))
        return featErr(out, 403, "No access to that room.");
      bool appFound = false;
      bool buttonFound = actionId.empty();
      std::string responseText;
      for (auto& extra : g_db.extras) {
        Json data;
        if (!extraData(extra, data)) continue;
        std::string extraAppId = data.getStr("appId", extra.targetId);
        if ((extra.kind == "app_install" && extra.ownerId == user.id &&
             (extra.id == appId || extraAppId == appId)) ||
            (extra.kind == "bot_app" &&
             (extra.id == appId || extraAppId == appId ||
              data.getStr("name") == appId)) ||
            (extra.kind == "app_home" &&
             (extra.id == appId || extraAppId == appId) &&
             (room.empty() || extra.room == room) &&
             canReadExtraLocked(user, extra))) {
          appFound = true;
          if (responseText.empty())
            responseText = data.getStr("responseText");
        }
        if ((extra.kind == "bot_button" || extra.kind == "bot_modal") &&
            (room.empty() || extra.room == room) &&
            canReadExtraLocked(user, extra)) {
          std::string extraActionId =
              data.getStr("actionId", data.getStr("id", extra.id));
          std::string buttonAppId = data.getStr("appId", extra.targetId);
          if ((actionId.empty() || extraActionId == actionId ||
               extra.id == actionId) &&
              (buttonAppId.empty() || buttonAppId == appId)) {
            buttonFound = true;
            appFound = true;
            if (!data.getStr("responseText").empty())
              responseText = data.getStr("responseText");
          }
        }
      }
      if (!appFound) return featErr(out, 404, "App not found.");
      if (!buttonFound) return featErr(out, 404, "App action not found.");
      Extra record;
      record.id = makeId("x");
      record.kind = "interactive_action";
      record.ownerId = user.id;
      record.room = room;
      record.targetId = appId.substr(0, 80);
      Json recordData = Json::object();
      recordData.set("appId", Json::string(appId));
      recordData.set("actionId", Json::string(actionId));
      recordData.set("payload", payload);
      recordData.set("ts", Json::number(static_cast<double>(nowMs())));
      record.dataJson = jsonStringify(recordData);
      record.created = record.updated = nowMs();
      recordId = record.id;
      g_db.extras.push_back(record);
      responseText = trim(responseText);
      if (!responseText.empty() && !room.empty() &&
          responseText.size() <= 3900 && !hasControl(responseText, true) &&
          validUtf8(responseText) && canPostRoomLocked(user, room)) {
        botDecorated = botMessageLocked(room, responseText);
        botRoom = room;
      }
      saveDbLocked();
    }
    if (!botRoom.empty()) {
      Json data = Json::object();
      data.set("message", botDecorated);
      broadcastToRoom("message", data, botRoom);
    }
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("recordId", Json::string(recordId));
    out = jsonResponse(200, root);
    return true;
  }

  // ---- Push subscriptions and test send ----
  if (route == "/api/push/subscribe" && method == "POST") {
    if (!rateAllow("push-subscribe:" + user.id, 20, 3600) ||
        !rateAllow("push-subscribe-ip:" + clientIp(req), 40, 3600))
      return featErr(out, 429, "Slow down a bit.");
    std::string endpoint = trim(body.getStr("endpoint"));
    const Json* keys = body.find("keys");
    std::string p256dh = keys && keys->type == Json::Obj
        ? keys->getStr("p256dh") : body.getStr("p256dh");
    std::string authKey = keys && keys->type == Json::Obj
        ? keys->getStr("auth") : body.getStr("auth");
    hc::Url parsed;
    if (!hc::parseUrl(endpoint, parsed) || parsed.scheme != "https" ||
        parsed.port != 443)
      return featErr(out, 400, "Push endpoint must use https on port 443.");
    {
      // Public hostname pattern: no IP literals, localhost, or
      // internal names. HACKO_PUSH_ALLOW_HOSTS (comma separated
      // host suffixes) narrows it to an allowlist when set.
      std::string host = toLower(parsed.host);
      bool ipLiteral = !host.empty() &&
          host.find_first_not_of("0123456789.") == std::string::npos;
      bool badHost = ipLiteral || host.find(':') != std::string::npos ||
          host == "localhost" || host.find('.') == std::string::npos ||
          (host.size() > 6 &&
           host.compare(host.size() - 6, 6, ".local") == 0) ||
          (host.size() > 9 &&
           host.compare(host.size() - 9, 9, ".internal") == 0);
      const char* allowHosts = std::getenv("HACKO_PUSH_ALLOW_HOSTS");
      if (!badHost && allowHosts && std::string(allowHosts).size()) {
        badHost = true;
        std::string list = toLower(allowHosts);
        size_t pos = 0;
        while (pos <= list.size()) {
          size_t comma = list.find(',', pos);
          std::string suffix = trim(list.substr(
              pos, comma == std::string::npos ? std::string::npos
                                              : comma - pos));
          if (!suffix.empty() &&
              (host == suffix ||
               (host.size() > suffix.size() &&
                host.compare(host.size() - suffix.size(),
                             suffix.size(), suffix) == 0 &&
                host[host.size() - suffix.size() - 1] == '.')))
            badHost = false;
          if (comma == std::string::npos) break;
          pos = comma + 1;
        }
      }
      if (badHost)
        return featErr(out, 400, "Push endpoint host is not allowed.");
    }
    std::string uaPublic, authSecret;
    if (!b64UrlDecode(p256dh, uaPublic) || uaPublic.size() != 65 ||
        uaPublic[0] != 0x04 || !b64UrlDecode(authKey, authSecret) ||
        authSecret.size() < 16)
      return featErr(out, 400, "Push subscription keys are not valid.");
    std::string target = toHex(sha256(endpoint)).substr(0, 32);
    std::lock_guard<std::mutex> lock(g_dbMutex);
    long long count = 0;
    for (auto& extra : g_db.extras)
      if (extra.kind == "push_subscription" && extra.ownerId == user.id &&
          extra.targetId != target)
        count++;
    if (count >= 20) return featErr(out, 400, "Too many push subscriptions.");
    Json data = Json::object();
    data.set("endpoint", Json::string(endpoint));
    data.set("p256dhEnc", Json::string(encryptField(p256dh)));
    data.set("authEnc", Json::string(encryptField(authKey)));
    data.set("created", Json::number(static_cast<double>(nowMs())));
    std::string id = upsertExtraLocked("push_subscription", user.id, "",
                                       target, data);
    saveDbLocked();
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("id", Json::string(id));
    out = jsonResponse(201, root);
    return true;
  }
  if ((route == "/api/push/subscribe" && method == "DELETE") ||
      (route == "/api/push/unsubscribe" &&
       (method == "DELETE" || method == "POST"))) {
    std::string endpoint = query.count("endpoint") ? query.at("endpoint")
                                                   : body.getStr("endpoint");
    std::string id = body.getStr("id");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    size_t before = g_db.extras.size();
    std::string target = endpoint.empty()
        ? "" : toHex(sha256(trim(endpoint))).substr(0, 32);
    g_db.extras.erase(
        std::remove_if(g_db.extras.begin(), g_db.extras.end(),
            [&](const Extra& extra) {
              return extra.kind == "push_subscription" &&
                     extra.ownerId == user.id &&
                     ((!target.empty() && extra.targetId == target) ||
                      (!id.empty() && extra.id == id));
            }),
        g_db.extras.end());
    if (g_db.extras.size() == before)
      return featErr(out, 404, "Push subscription not found.");
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/push/test" && method == "POST") {
    if (!rateAllow("push-test:" + user.id, 10, 600))
      return featErr(out, 429, "Slow down a bit.");
    struct Subscription {
      std::string endpoint, uaPublic, authSecret;
    };
    std::vector<Subscription> subscriptions;
    std::string vapidPublic, vapidPrivate;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      bool created = false;
      if (!ensureVapidLocked(vapidPublic, vapidPrivate, created))
        return featErr(out, 500, "Push is not available.");
      if (created) saveDbLocked();
      std::string onlyEndpoint = trim(body.getStr("endpoint"));
      for (auto& extra : g_db.extras) {
        if (extra.kind != "push_subscription" || extra.ownerId != user.id)
          continue;
        Json data;
        if (!extraData(extra, data)) continue;
        std::string endpoint = data.getStr("endpoint");
        if (!onlyEndpoint.empty() && endpoint != onlyEndpoint) continue;
        std::string p256dh, authKey;
        Subscription subscription;
        subscription.endpoint = endpoint;
        if (decryptField(data.getStr("p256dhEnc"), p256dh) &&
            decryptField(data.getStr("authEnc"), authKey) &&
            b64UrlDecode(p256dh, subscription.uaPublic) &&
            b64UrlDecode(authKey, subscription.authSecret))
          subscriptions.push_back(subscription);
        if (subscriptions.size() >= 20) break;
      }
    }
    Json payloadJson = Json::object();
    payloadJson.set("title", Json::string(
        trim(body.getStr("title", "Hacko")).substr(0, 100)));
    payloadJson.set("body", Json::string(
        trim(body.getStr("body", "Test notification")).substr(0, 500)));
    std::string payload = jsonStringify(payloadJson);
    std::string rpId = rpIdFromRequest(req);
    std::string subject = rpId.find('.') != std::string::npos
        ? "mailto:admin@" + rpId : "mailto:admin@localhost";
    long long sent = 0, failed = 0;
    Json results = Json::array();
    for (auto& subscription : subscriptions) {
      std::string error;
      int status = sendWebPush(subscription.endpoint, subscription.uaPublic,
                               subscription.authSecret, payload, vapidPublic,
                               vapidPrivate, subject, error);
      bool ok = status >= 200 && status < 300;
      if (ok) sent++;
      else failed++;
      hc::Url parsed;
      Json entry = Json::object();
      entry.set("host", Json::string(
          hc::parseUrl(subscription.endpoint, parsed) ? parsed.host : ""));
      entry.set("status", Json::number(status));
      entry.set("ok", Json::boolean(ok));
      if (!error.empty()) entry.set("error", Json::string(error));
      results.arr.push_back(entry);
    }
    Json root = Json::object();
    root.set("ok", Json::boolean(sent > 0));
    root.set("configured", Json::boolean(true));
    root.set("subscriptions",
             Json::number(static_cast<double>(subscriptions.size())));
    root.set("attempted",
             Json::number(static_cast<double>(subscriptions.size())));
    root.set("sent", Json::number(static_cast<double>(sent)));
    root.set("failed", Json::number(static_cast<double>(failed)));
    root.set("results", results);
    if (subscriptions.empty())
      root.set("note", Json::string("No push subscriptions."));
    out = jsonResponse(200, root);
    return true;
  }

  // ---- Slack import and workspace export ----
  if (route == "/api/import/slack" && method == "POST") {
    if (!isOwner(user))
      return featErr(out, 403, "Only the owner can do that.");
    const Json* usersField = body.find("users");
    const Json* channelsField = body.find("channels");
    const Json* messagesField = body.find("messages");
    if ((usersField && usersField->type != Json::Arr) ||
        (channelsField && channelsField->type != Json::Arr) ||
        (messagesField && messagesField->type != Json::Arr))
      return featErr(out, 400, "Import is not valid.");
    size_t userCount = usersField ? usersField->arr.size() : 0;
    size_t channelCount = channelsField ? channelsField->arr.size() : 0;
    size_t messageCount = messagesField ? messagesField->arr.size() : 0;
    if (userCount > 500 || channelCount > 200 || messageCount > 5000)
      return featErr(out, 400, "Import is too large.");
    long long createdUsers = 0, createdChannels = 0, createdMessages = 0;
    long long skippedUsers = 0, skippedChannels = 0, skippedMessages = 0;
    std::map<std::string, std::string> userMap, channelMap;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (usersField) {
        for (auto& entry : usersField->arr) {
          if (entry.type != Json::Obj) { skippedUsers++; continue; }
          std::string externalId = entry.getStr("id");
          std::string name = toLower(trim(entry.getStr("name")));
          std::string realName = trim(entry.getStr(
              "real_name", entry.getStr("realName", entry.getStr("name"))));
          std::string email = trim(entry.getStr("email"));
          if (!validEmail(email)) email.clear();
          std::string username;
          for (char c : name) {
            bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '_' || c == '.' || c == '-';
            username += ok ? c : '_';
          }
          while (!username.empty() &&
                 (username.front() == '.' || username.front() == '-'))
            username.erase(username.begin());
          if (username.size() > 24) username = username.substr(0, 24);
          if (username.size() < 2) username = "imported_" + randomHex(3);
          const User* existing = nullptr;
          for (auto& candidate : g_db.users) {
            if (candidate.bot) continue;
            if (candidate.username == username ||
                (!email.empty() &&
                 toLower(candidate.email) == toLower(email))) {
              existing = &candidate;
              break;
            }
          }
          if (existing) {
            if (!externalId.empty()) userMap[externalId] = existing->id;
            skippedUsers++;
            continue;
          }
          if (!validUsername(username)) {
            username = "imported_" + randomHex(3);
          }
          std::string unique = username;
          for (int attempt = 2; attempt < 100; attempt++) {
            bool taken = false;
            for (auto& candidate : g_db.users)
              if (candidate.username == unique) taken = true;
            if (!taken) break;
            std::string suffix = std::to_string(attempt);
            unique = username.substr(0, 24 - suffix.size()) + suffix;
          }
          User imported;
          imported.id = makeId("u");
          imported.username = unique;
          imported.displayName =
              realName.empty() || realName.size() > 40 ||
                      hasControl(realName, false) || !validUtf8(realName)
                  ? unique : realName;
          imported.email = email;
          imported.saltHex = toHex(randomBytes(16));
          // Random unknown password hash. The account is disabled.
          imported.hashHex = toHex(randomBytes(32));
          imported.iterations = PBKDF2_ITERATIONS;
          imported.role = "member";
          imported.banned = true;
          imported.created = nowMs();
          imported.lastSeen = 0;
          syncAdminFlag(imported);
          std::string importedId = imported.id;
          g_db.users.push_back(imported);
          if (!externalId.empty()) userMap[externalId] = importedId;
          createdUsers++;
        }
      }
      if (channelsField) {
        for (auto& entry : channelsField->arr) {
          if (entry.type != Json::Obj) { skippedChannels++; continue; }
          std::string externalId = entry.getStr("id");
          std::string name = normalizeChannelName(entry.getStr("name"));
          if (name.empty() || name.size() > 60) {
            skippedChannels++;
            continue;
          }
          const Channel* existing = nullptr;
          for (auto& candidate : g_db.channels)
            if (candidate.name == name) existing = &candidate;
          if (existing) {
            if (!externalId.empty()) channelMap[externalId] = existing->id;
            channelMap[name] = existing->id;
            skippedChannels++;
            continue;
          }
          Channel channel;
          channel.id = makeId("c");
          channel.name = name;
          channel.topic = trim(entry.getStr("topic")).substr(0, 200);
          if (hasControl(channel.topic, false) ||
              !validUtf8(channel.topic))
            channel.topic.clear();
          channel.createdBy = user.id;
          channel.created = nowMs();
          channel.isPrivate = entry.getBool("is_private",
                                            entry.getBool("isPrivate"));
          channel.membersSet = true;
          channel.members.push_back(user.id);
          const Json* members = entry.find("members");
          if (members && members->type == Json::Arr) {
            for (auto& member : members->arr) {
              if (member.type != Json::Str) continue;
              auto mapped = userMap.find(member.str);
              std::string memberId = mapped == userMap.end()
                  ? member.str : mapped->second;
              if (findUserLocked(memberId) &&
                  !containsId(channel.members, memberId))
                channel.members.push_back(memberId);
            }
          }
          std::string channelId = channel.id;
          g_db.channels.push_back(channel);
          if (!externalId.empty()) channelMap[externalId] = channelId;
          channelMap[name] = channelId;
          createdChannels++;
        }
      }
      if (messagesField) {
        struct PendingParent {
          std::string messageId, parentKey;
        };
        std::vector<PendingParent> pendingParents;
        std::map<std::string, std::string> messageBySlackTs;
        for (auto& entry : messagesField->arr) {
          if (entry.type != Json::Obj) { skippedMessages++; continue; }
          std::string channelKey = entry.getStr("channel");
          std::string room;
          auto mappedChannel = channelMap.find(channelKey);
          if (mappedChannel != channelMap.end()) room = mappedChannel->second;
          else if (findChannelLocked(channelKey)) room = channelKey;
          else {
            std::string name = normalizeChannelName(channelKey);
            auto byName = channelMap.find(name);
            if (byName != channelMap.end()) room = byName->second;
            else
              for (auto& candidate : g_db.channels)
                if (candidate.name == name) room = candidate.id;
          }
          std::string authorKey = entry.getStr("user");
          std::string authorId;
          auto mappedUser = userMap.find(authorKey);
          if (mappedUser != userMap.end()) authorId = mappedUser->second;
          else if (findUserLocked(authorKey)) authorId = authorKey;
          else {
            const User* byName = findUsernameLocked(toLower(authorKey));
            if (byName) authorId = byName->id;
          }
          std::string text = entry.getStr("text");
          if (room.empty() || authorId.empty() || trim(text).empty() ||
              text.size() > MAX_MESSAGE_BYTES || hasControl(text, true) ||
              !validUtf8(text)) {
            skippedMessages++;
            continue;
          }
          long long ts = nowMs();
          const Json* tsField = entry.find("ts");
          std::string tsText;
          if (tsField && tsField->type == Json::Num) {
            double value = tsField->num;
            ts = value < 100000000000.0
                ? static_cast<long long>(value * 1000)
                : static_cast<long long>(value);
            tsText = workflowVariableText(*tsField);
          } else if (tsField && tsField->type == Json::Str) {
            tsText = tsField->str;
            double value = std::strtod(tsText.c_str(), nullptr);
            if (value > 0)
              ts = value < 100000000000.0
                  ? static_cast<long long>(value * 1000)
                  : static_cast<long long>(value);
          }
          if (ts <= 0 || ts > nowMs() + 24LL * 3600 * 1000) ts = nowMs();
          Message message;
          message.id = makeId("m");
          message.room = room;
          message.authorId = authorId;
          message.text = text;
          message.ts = ts;
          std::string messageId = message.id;
          g_db.messages.push_back(message);
          if (!tsText.empty())
            messageBySlackTs[channelKey + "|" + tsText] = messageId;
          std::string threadTs = entry.getStr("thread_ts");
          if (!threadTs.empty() && threadTs != tsText)
            pendingParents.push_back(
                {messageId, channelKey + "|" + threadTs});
          createdMessages++;
        }
        for (auto& pending : pendingParents) {
          auto parent = messageBySlackTs.find(pending.parentKey);
          if (parent == messageBySlackTs.end()) continue;
          Message* message = findMessageMutLocked(pending.messageId);
          if (message) message->parentId = parent->second;
        }
      }
      Json importData = Json::object();
      importData.set("source", Json::string("slack"));
      importData.set("users", Json::number(static_cast<double>(createdUsers)));
      importData.set("channels",
                     Json::number(static_cast<double>(createdChannels)));
      importData.set("messages",
                     Json::number(static_cast<double>(createdMessages)));
      importData.set("ts", Json::number(static_cast<double>(nowMs())));
      Extra record;
      record.id = makeId("x");
      record.kind = "import_record";
      record.ownerId = user.id;
      record.dataJson = jsonStringify(importData);
      record.created = record.updated = nowMs();
      g_db.extras.push_back(record);
      queueAuditEventLocked("slack_import", user.id,
                            "messages=" + std::to_string(createdMessages));
      saveDbLocked();
    }
    audit("slack_import", req.ip, user.username);
    Json counts = Json::object();
    counts.set("users", Json::number(static_cast<double>(createdUsers)));
    counts.set("channels", Json::number(static_cast<double>(createdChannels)));
    counts.set("messages", Json::number(static_cast<double>(createdMessages)));
    Json skipped = Json::object();
    skipped.set("users", Json::number(static_cast<double>(skippedUsers)));
    skipped.set("channels", Json::number(static_cast<double>(skippedChannels)));
    skipped.set("messages", Json::number(static_cast<double>(skippedMessages)));
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("counts", counts);
    root.set("created", counts);
    root.set("skipped", skipped);
    out = jsonResponse(200, root);
    return true;
  }
  if ((route == "/api/export/workspace" ||
       route == "/api/export/workspace.zip") && method == "GET") {
    if (!isOwner(user))
      return featErr(out, 403, "Only the owner can do that.");
    Json root = Json::object();
    std::string channelsCsv = "id,name,topic,private,archived,members\n";
    std::string messagesCsv = "id,room,authorId,ts,text\n";
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const User* fresh = findUserLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      root.set("workspace", workspaceJsonLocked());
      root.set("exportedAt", Json::number(static_cast<double>(nowMs())));
      Json users = Json::array();
      for (auto& person : g_db.users)
        users.arr.push_back(publicUserLocked(person, onlineUsers()));
      root.set("users", users);
      Json channels = Json::array();
      for (auto& channel : g_db.channels) {
        channels.arr.push_back(channelJsonLocked(channel, *fresh));
        channelsCsv += csvEscape(channel.id) + "," +
                       csvEscape(channel.name) + "," +
                       csvEscape(channel.topic) + "," +
                       (channel.isPrivate ? "true" : "false") + "," +
                       (channel.archived ? "true" : "false") + "," +
                       std::to_string(effectiveMembersLocked(channel).size()) +
                       "\n";
      }
      root.set("channels", channels);
      Json messages = Json::array();
      for (auto& message : g_db.messages) {
        if (message.deleted) continue;
        messages.arr.push_back(decorateMessageLocked(message, user.id));
        messagesCsv += csvEscape(message.id) + "," +
                       csvEscape(message.room) + "," +
                       csvEscape(message.authorId) + "," +
                       std::to_string(message.ts) + "," +
                       csvEscape(message.text) + "\n";
      }
      root.set("messages", messages);
      Json extras = Json::array();
      for (auto& extra : g_db.extras) {
        int scope = extraScope(extra.kind);
        if (scope != 2 && scope != 3) continue;
        extras.arr.push_back(extraJson(extra));
      }
      root.set("extras", extras);
      Json files = Json::array();
      for (auto& file : g_db.files) files.arr.push_back(fileJson(file));
      root.set("files", files);
    }
    if (route == "/api/export/workspace.zip") {
      out.status = 200;
      out.body = makeStoreZip({{"workspace.json", jsonStringify(root)},
                               {"channels.csv", channelsCsv},
                               {"messages.csv", messagesCsv}});
      out.contentType = "application/zip";
      out.headers = {{"Content-Disposition",
                      "attachment; filename=\"hacko-workspace.zip\""}};
      return true;
    }
    out = jsonResponse(200, root);
    out.headers = {{"Content-Disposition",
                    "attachment; filename=\"hacko-workspace.json\""}};
    return true;
  }

  return false;
}

static bool handleFeatures(const Request& req, const AuthContext& auth,
                           const std::string& route, const std::string& method,
                           const std::vector<std::string>& parts,
                           const std::map<std::string, std::string>& query,
                           Response& out) {
  const User& user = auth.user;
  Json okJson = Json::object();
  okJson.set("ok", Json::boolean(true));
  bool stateChanging = method != "GET" && method != "HEAD";
  if (stateChanging && !rateAllow("feat:" + user.id, 600, 60))
    return featErr(out, 429, "Slow down a bit.");
  Json body;
  if (stateChanging && !parseFeatBody(req, body))
    return featErr(out, 400, "Invalid request.");

  {
    Response realRes;
    if (handleRealFeatures(req, auth, route, method, parts, query, body,
                           realRes)) {
      out = realRes;
      return true;
    }
  }
  if (handleParityV2(req, auth, route, method, parts, query, body, out))
    return true;

  if (route == "/api/health" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    long long users = 0;
    for (auto& u : g_db.users) if (!u.bot) users++;
    root.set("users", Json::number(static_cast<double>(users)));
    root.set("channels", Json::number(static_cast<double>(g_db.channels.size())));
    root.set("messages", Json::number(static_cast<double>(g_db.messages.size())));
    root.set("uptimeSec", Json::number(
        static_cast<double>(std::max(0LL, nowSec() - g_startedAtSec))));
    Json shield = Json::object();
    shield.set("on", Json::boolean(true));
    shield.set("level", Json::string(shieldLevel()));
    shield.set("goService", Json::number(
        g_swarmReady ? swarmPortNum() : 0));
    {
      std::lock_guard<std::mutex> lock(g_swarmMutex);
      shield.set("blocked", Json::number(
          static_cast<double>(g_swarmBlocked.size())));
    }
    shield.set("reports", Json::number(
        static_cast<double>(g_swarmReports.load())));
    root.set("swarmShield", shield);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/metrics" && method == "GET") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("users", Json::number(static_cast<double>(g_db.users.size())));
    root.set("channels", Json::number(static_cast<double>(g_db.channels.size())));
    root.set("messages", Json::number(static_cast<double>(g_db.messages.size())));
    root.set("files", Json::number(static_cast<double>(g_db.files.size())));
    root.set("sessions", Json::number(static_cast<double>(g_db.sessions.size())));
    struct stat st;
    long long bytes = 0;
    if (stat(g_dbPath.c_str(), &st) == 0) bytes += st.st_size;
    if (stat((g_dbPath + "-wal").c_str(), &st) == 0) bytes += st.st_size;
    root.set("dbBytes", Json::number(static_cast<double>(bytes)));
    root.set("uptimeSec", Json::number(
        static_cast<double>(std::max(0LL, nowSec() - g_startedAtSec))));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/password" && method == "POST") {
    std::string current = body.getStr("current");
    if (current.empty()) current = body.getStr("currentPassword");
    std::string password = body.getStr("newPassword");
    if (password.empty()) password = body.getStr("password");
    if (!validPassword(password))
      return featErr(out, 400, "Password must be at least 8 characters.");
    User freshCopy;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const User* fresh = findUserLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      freshCopy = *fresh;
    }
    if (!checkPassword(freshCopy, current))
      return featErr(out, 401, "Wrong password.");
    std::string salt = randomBytes(16);
    std::string hash = pbkdf2Sha256(password, salt, PBKDF2_ITERATIONS, 32);
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      User* fresh = findUserMutLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      fresh->saltHex = toHex(salt);
      fresh->hashHex = toHex(hash);
      fresh->iterations = PBKDF2_ITERATIONS;
      notePasswordChangedLocked(user.id);
      revokeUserCredentialsLocked(user.id, auth.sessionHash);
      saveDbLocked();
    }
    audit("password_changed", req.ip, user.username);
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/account/delete" && method == "POST") {
    User freshCopy;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const User* fresh = findUserLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      freshCopy = *fresh;
    }
    if (!checkPassword(freshCopy, body.getStr("password")))
      return featErr(out, 401, "Wrong password.");
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      deleteUserLocked(user.id, true);
      saveDbLocked();
    }
    audit("account_deleted", req.ip, user.username);
    out = jsonResponse(200, okJson);
    out.headers = {{"Set-Cookie", "hacko_session=" + cookieFlags(true, 0)},
                   {"Set-Cookie", "hacko_csrf=" + cookieFlags(false, 0)}};
    return true;
  }
  if (route == "/api/export/me" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    const User* fresh = findUserLocked(user.id);
    if (!fresh) return featErr(out, 401, "Not logged in.");
    Json root = Json::object();
    root.set("me", publicUserLocked(*fresh, onlineUsers(), user.id));
    Json messages = Json::array();
    for (auto& m : g_db.messages)
      if (m.authorId == user.id)
        messages.arr.push_back(decorateMessageLocked(m, user.id));
    root.set("messages", messages);
    Json channels = Json::array();
    for (auto& c : g_db.channels)
      if (isChannelMemberLocked(c, user.id))
        channels.arr.push_back(channelJsonLocked(c, *fresh));
    root.set("channels", channels);
    root.set("saved", strListJson(fresh->savedMessageIds));
    Json reminders = Json::array();
    for (auto& r : g_db.reminders)
      if (r.userId == user.id) reminders.arr.push_back(reminderJson(r));
    root.set("reminders", reminders);
    Json scheduled = Json::array();
    for (auto& sItem : g_db.scheduled)
      if (sItem.userId == user.id) scheduled.arr.push_back(scheduledJson(sItem));
    root.set("scheduled", scheduled);
    Json files = Json::array();
    for (auto& f : g_db.files)
      if (f.uploaderId == user.id) files.arr.push_back(fileJson(f));
    root.set("files", files);
    Json drafts = Json::array();
    for (auto& d : g_db.drafts)
      if (d.userId == user.id) {
        Json j = Json::object();
        j.set("room", Json::string(d.room));
        j.set("text", Json::string(d.text));
        drafts.arr.push_back(j);
      }
    root.set("drafts", drafts);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/sessions" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& kv : g_db.sessions) {
      if (kv.second.userId != user.id) continue;
      Json j = Json::object();
      j.set("id", Json::string(kv.first.substr(0, 12)));
      j.set("expires", Json::number(static_cast<double>(kv.second.expires)));
      j.set("current", Json::boolean(kv.first == auth.sessionHash));
      list.arr.push_back(j);
    }
    Json root = Json::object(); root.set("sessions", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/sessions/revoke" && method == "POST") {
    std::string id = body.getStr("id");
    if (id.size() < 8) return featErr(out, 400, "Session is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    bool removed = false;
    for (auto it = g_db.sessions.begin(); it != g_db.sessions.end();) {
      if (it->second.userId == user.id &&
          it->first.rfind(id, 0) == 0) {
        it = g_db.sessions.erase(it);
        removed = true;
      } else ++it;
    }
    if (!removed) return featErr(out, 404, "Session not found.");
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/sessions/revoke-others" && method == "POST") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    for (auto it = g_db.sessions.begin(); it != g_db.sessions.end();) {
      if (it->second.userId == user.id && it->first != auth.sessionHash)
        it = g_db.sessions.erase(it);
      else ++it;
    }
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/login-history" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto it = g_db.loginHistory.rbegin();
         it != g_db.loginHistory.rend() && list.arr.size() < 50; ++it) {
      if (it->userId != user.id) continue;
      Json j = Json::object();
      j.set("id", Json::string(it->id));
      j.set("ip", Json::string(it->ip));
      j.set("ts", Json::number(static_cast<double>(it->ts)));
      j.set("ok", Json::boolean(it->ok));
      list.arr.push_back(j);
    }
    Json root = Json::object(); root.set("history", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/totp/setup" && method == "POST") {
    if (!rateAllow("totp-setup:" + user.id, 10, 600))
      return featErr(out, 429, "Slow down a bit.");
    User freshCopy;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const User* fresh = findUserLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      freshCopy = *fresh;
    }
    std::string password = body.getStr("password");
    if (password.empty()) password = body.getStr("currentPassword");
    if (!checkPassword(freshCopy, password))
      return featErr(out, 401, "Wrong password.");
    std::string secret = base32Encode(randomBytes(20));
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      User* fresh = findUserMutLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      if (fresh->totpEnabled) {
        std::string code = body.getStr("totp");
        if (code.empty()) code = body.getStr("code");
        if (code.empty()) code = body.getStr("currentTotp");
        if (!checkTotpLocked(fresh->id, fresh->totpSecretEnc, code,
                             true)) {
          saveDbLocked();
          return featErr(out, 401, "Enter your current 2FA code.");
        }
        fresh = findUserMutLocked(user.id);
        if (!fresh) return featErr(out, 401, "Not logged in.");
      }
      // Pending secret only. The old secret and enabled flag stay
      // until verify succeeds, so a stray setup cannot turn 2FA off.
      Json pending = Json::object();
      pending.set("secretEnc", Json::string(encryptField(secret)));
      pending.set("expiresAt",
                  Json::number(static_cast<double>(nowMs() + 600000)));
      upsertExtraLocked("totp_pending", user.id, "", "", pending);
      saveDbLocked();
    }
    Json root = Json::object();
    root.set("secret", Json::string(secret));
    root.set("otpauth", Json::string(
        "otpauth://totp/Hacko:" + user.username +
        "?secret=" + secret + "&issuer=Hacko&digits=6&period=30"));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/totp/verify" && method == "POST") {
    std::string code = body.getStr("code");
    if (code.empty()) code = body.getStr("totp");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* fresh = findUserMutLocked(user.id);
    if (!fresh) return featErr(out, 401, "Not logged in.");
    std::string pendingEnc;
    {
      Extra* pending = findExtraLocked("totp_pending", user.id, "");
      if (pending) {
        Json data;
        if (extraData(*pending, data) &&
            data.getInt("expiresAt") > nowMs())
          pendingEnc = data.getStr("secretEnc");
      }
    }
    std::string secretEnc = pendingEnc.empty() ? fresh->totpSecretEnc
                                               : pendingEnc;
    if (secretEnc.empty())
      return featErr(out, 400, "Set up 2FA first.");
    if (!checkTotpLocked(user.id, secretEnc, code, false)) {
      saveDbLocked();
      return featErr(out, 400, "That code is not right.");
    }
    fresh = findUserMutLocked(user.id);
    if (!fresh) return featErr(out, 401, "Not logged in.");
    fresh->totpSecretEnc = secretEnc;
    fresh->totpEnabled = true;
    g_db.extras.erase(
        std::remove_if(g_db.extras.begin(), g_db.extras.end(),
            [&](const Extra& e) {
              return e.kind == "totp_pending" && e.ownerId == user.id;
            }),
        g_db.extras.end());
    resetTotpStateLocked(user.id);
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/totp/disable" && method == "POST") {
    User freshCopy;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const User* fresh = findUserLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      freshCopy = *fresh;
    }
    if (!checkPassword(freshCopy, body.getStr("password")))
      return featErr(out, 401, "Wrong password.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* fresh = findUserMutLocked(user.id);
    if (fresh) {
      fresh->totpEnabled = false;
      fresh->totpSecretEnc.clear();
      saveDbLocked();
    }
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/presence" && method == "POST") {
    std::string presence = trim(body.getStr("presence"));
    if (presence != "online" && presence != "away" && presence != "busy")
      return featErr(out, 400, "Presence is not valid.");
    Json eventData = Json::object();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      User* fresh = findUserMutLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      fresh->presence = presence;
      saveDbLocked();
      eventData.set("user", publicUserLocked(*fresh, onlineUsers(), user.id));
    }
    broadcast("user_updated", eventData, nullptr);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("presence", Json::string(presence));
    out = jsonResponse(200, root);
    return true;
  }
  if ((route == "/api/block" || route == "/api/mute-user") && method == "POST") {
    bool isBlock = route == "/api/block";
    std::string targetId = body.getStr("userId");
    bool want = isBlock ? body.getBool("blocked", true)
                        : body.getBool("muted", true);
    std::lock_guard<std::mutex> lock(g_dbMutex);
    const User* target = findUserLocked(targetId);
    if (!target || target->bot || targetId == user.id)
      return featErr(out, 400, "User not found.");
    auto& list = isBlock ? g_db.blocks : g_db.userMutes;
    list.erase(std::remove_if(list.begin(), list.end(),
        [&](const PairRel& r) {
          return r.userId == user.id && r.targetId == targetId;
        }), list.end());
    if (want) list.push_back({user.id, targetId});
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/blocks" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json blocks = Json::array(), mutes = Json::array();
    for (auto& r : g_db.blocks)
      if (r.userId == user.id) blocks.arr.push_back(Json::string(r.targetId));
    for (auto& r : g_db.userMutes)
      if (r.userId == user.id) mutes.arr.push_back(Json::string(r.targetId));
    Json root = Json::object();
    root.set("blocks", blocks);
    root.set("mutedUsers", mutes);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/drafts" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& d : g_db.drafts)
      if (d.userId == user.id) {
        Json j = Json::object();
        j.set("room", Json::string(d.room));
        j.set("text", Json::string(d.text));
        j.set("updated", Json::number(static_cast<double>(d.updated)));
        list.arr.push_back(j);
      }
    Json root = Json::object(); root.set("drafts", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/drafts" && method == "POST") {
    std::string room = body.getStr("room");
    std::string text = body.getStr("text");
    if (text.size() > MAX_MESSAGE_BYTES || hasControl(text, true) ||
        !validUtf8(text))
      return featErr(out, 400, "Draft is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!canAccessRoomLocked(user, room))
      return featErr(out, 403, "No access to that room.");
    g_db.drafts.erase(std::remove_if(g_db.drafts.begin(), g_db.drafts.end(),
        [&](const Draft& d) { return d.userId == user.id && d.room == room; }),
        g_db.drafts.end());
    if (!text.empty()) {
      Draft d;
      d.userId = user.id; d.room = room; d.text = text; d.updated = nowMs();
      g_db.drafts.push_back(d);
    }
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/drafts" && method == "DELETE") {
    std::string room = query.count("room") ? query.at("room") : body.getStr("room");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    g_db.drafts.erase(std::remove_if(g_db.drafts.begin(), g_db.drafts.end(),
        [&](const Draft& d) { return d.userId == user.id && d.room == room; }),
        g_db.drafts.end());
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  // /api/messages/<id>/mark-unread, /history, /poll/close
  if (parts.size() >= 4 && parts[0] == "api" && parts[1] == "messages") {
    std::string msgId = parts[2];
    if (parts[3] == "mark-unread" && method == "POST" && parts.size() == 4) {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      Message* msg = findMessageMutLocked(msgId);
      if (!msg || !canAccessRoomLocked(user, msg->room))
        return featErr(out, 404, "Message not found.");
      g_db.reads[user.id][msg->room] = msg->ts - 1;
      saveDbLocked();
      Json root = Json::object();
      root.set("ok", Json::boolean(true));
      root.set("room", Json::string(msg->room));
      out = jsonResponse(200, root);
      return true;
    }
    if (parts[3] == "history" && method == "GET" && parts.size() == 4) {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      Message* msg = findMessageMutLocked(msgId);
      if (!msg || msg->deleted || !canAccessRoomLocked(user, msg->room))
        return featErr(out, 404, "Message not found.");
      if (msg->authorId != user.id && !isModOrAbove(user))
        return featErr(out, 403, "Only the author or a mod can see edit history.");
      Json list = Json::array();
      for (auto& entry : msg->editHistory) {
        Json j = Json::object();
        j.set("ts", Json::number(static_cast<double>(entry.first)));
        j.set("text", Json::string(entry.second));
        list.arr.push_back(j);
      }
      Json root = Json::object();
      root.set("history", list);
      root.set("current", Json::string(msg->deleted ? "" : msg->text));
      out = jsonResponse(200, root);
      return true;
    }
    if (parts[3] == "poll" && parts.size() == 5 && parts[4] == "close" &&
        method == "POST") {
      Json decorated;
      std::string room;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Message* msg = findMessageMutLocked(msgId);
        if (!msg || msg->deleted || msg->type != "poll" ||
            !canAccessRoomLocked(user, msg->room))
          return featErr(out, 404, "Poll not found.");
        if (msg->authorId != user.id && !isModOrAbove(user))
          return featErr(out, 403, "Only the poll creator or a mod can close it.");
        msg->pollClosed = true;
        room = msg->room;
        saveDbLocked();
        decorated = decorateMessageLocked(*msg, user.id);
      }
      Json data = Json::object(); data.set("message", decorated);
      broadcastToRoom("message_update", data, room);
      Json root = Json::object(); root.set("message", decorated);
      out = jsonResponse(200, root);
      return true;
    }
  }
  if (route == "/api/rooms/mute" && method == "POST") {
    std::string room = body.getStr("room");
    std::string level = body.getStr("notifyLevel");
    if (!level.empty() && level != "all" && level != "mentions" &&
        level != "none")
      return featErr(out, 400, "Notify level is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!canAccessRoomLocked(user, room))
      return featErr(out, 403, "No access to that room.");
    RoomPref& pref = roomPrefMutLocked(user.id, room);
    if (body.find("muted")) pref.muted = body.getBool("muted");
    if (!level.empty()) pref.notifyLevel = level;
    if (body.find("starred")) pref.starred = body.getBool("starred");
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("room", Json::string(room));
    root.set("muted", Json::boolean(pref.muted));
    root.set("notifyLevel", Json::string(pref.notifyLevel));
    root.set("starred", Json::boolean(pref.starred));
    saveDbLocked();
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/channels/browse" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& c : g_db.channels) {
      // Browse is public channels the user can see: org channels
      // only show inside their org, guests only their own.
      if (c.isPrivate || !canSeeChannelLocked(user, c)) continue;
      list.arr.push_back(channelJsonLocked(c, user));
    }
    Json root = Json::object(); root.set("channels", list);
    out = jsonResponse(200, root);
    return true;
  }
  // /api/channels/<id>/star|stats|export|canvas|tasks|events|bookmarks
  if (parts.size() == 4 && parts[0] == "api" && parts[1] == "channels" &&
      (parts[3] == "star" || parts[3] == "stats" || parts[3] == "export" ||
       parts[3] == "canvas" || parts[3] == "tasks" || parts[3] == "events" ||
       parts[3] == "bookmarks")) {
    std::string channelId = parts[2];
    std::string sub = parts[3];
    if (sub == "star" && method == "POST") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !canSeeChannelLocked(user, *channel))
        return featErr(out, 404, "Channel not found.");
      RoomPref& pref = roomPrefMutLocked(user.id, channelId);
      pref.starred = body.find("starred") ? body.getBool("starred") : !pref.starred;
      saveDbLocked();
      Json root = Json::object();
      root.set("ok", Json::boolean(true));
      root.set("starred", Json::boolean(pref.starred));
      root.set("channel", channelJsonLocked(*channel, user));
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "stats" && method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !canSeeChannelLocked(user, *channel))
        return featErr(out, 404, "Channel not found.");
      long long messages = 0, files = 0, pins = 0;
      std::map<std::string, long long> posters;
      for (auto& m : g_db.messages) {
        if (m.room != channelId || m.deleted) continue;
        messages++;
        files += static_cast<long long>(m.attachments.size());
        if (m.pinned) pins++;
        posters[m.authorId]++;
      }
      std::vector<std::pair<std::string, long long>> sorted(
          posters.begin(), posters.end());
      std::sort(sorted.begin(), sorted.end(),
                [](const auto& a, const auto& b) { return a.second > b.second; });
      Json top = Json::array();
      for (size_t i = 0; i < sorted.size() && i < 5; i++) {
        const User* author = findUserLocked(sorted[i].first);
        Json j = Json::object();
        j.set("userId", Json::string(sorted[i].first));
        j.set("username", Json::string(author ? author->username : "unknown"));
        j.set("count", Json::number(static_cast<double>(sorted[i].second)));
        top.arr.push_back(j);
      }
      Json root = Json::object();
      root.set("messages", Json::number(static_cast<double>(messages)));
      root.set("members", Json::number(
          static_cast<double>(effectiveMembersLocked(*channel).size())));
      root.set("files", Json::number(static_cast<double>(files)));
      root.set("pins", Json::number(static_cast<double>(pins)));
      root.set("topPosters", top);
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "export" && method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can export that channel.");
      Json root = Json::object();
      root.set("channel", channelJsonLocked(*channel, user));
      Json messages = Json::array();
      for (auto& m : g_db.messages)
        if (m.room == channelId && !m.deleted)
          messages.arr.push_back(decorateMessageLocked(m, user.id));
      root.set("messages", messages);
      root.set("exportedAt", Json::number(static_cast<double>(nowMs())));
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "canvas" && method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can see that canvas.");
      Json root = Json::object();
      root.set("channelId", Json::string(channelId));
      root.set("text", Json::string(""));
      root.set("editorId", Json::string(""));
      root.set("updated", Json::number(0));
      for (auto& doc : g_db.canvases)
        if (doc.channelId == channelId) {
          root.set("text", Json::string(doc.text));
          root.set("editorId", Json::string(doc.editorId));
          root.set("updated", Json::number(static_cast<double>(doc.updated)));
        }
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "canvas" && method == "PUT") {
      std::string text = body.getStr("text");
      if (text.size() > 20000 || hasControl(text, true) || !validUtf8(text))
        return featErr(out, 400, "Canvas text is not valid.");
      std::unique_lock<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can edit that canvas.");
      CanvasDoc* doc = nullptr;
      for (auto& d : g_db.canvases)
        if (d.channelId == channelId) doc = &d;
      if (!doc) {
        g_db.canvases.push_back(CanvasDoc());
        doc = &g_db.canvases.back();
        doc->channelId = channelId;
      }
      doc->text = text;
      doc->editorId = user.id;
      doc->updated = nowMs();
      Json root = Json::object();
      root.set("channelId", Json::string(channelId));
      root.set("text", Json::string(doc->text));
      root.set("editorId", Json::string(doc->editorId));
      root.set("updated", Json::number(static_cast<double>(doc->updated)));
      saveDbLocked();
      out = jsonResponse(200, root);
      // Same event and payload shape as Node.
      Json canvas = root;
      canvas.set("room", Json::string(channelId));
      canvas.set("data", Json::string(doc->text));
      canvas.set("updatedBy", Json::string(doc->editorId));
      canvas.set("updatedAt",
                 Json::number(static_cast<double>(doc->updated)));
      Json eventData = Json::object();
      eventData.set("canvas", canvas);
      lock.unlock();
      broadcastToRoom("canvas_updated", eventData, channelId);
      return true;
    }
    if (sub == "tasks" && method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can see those tasks.");
      Json list = Json::array();
      for (auto& t : g_db.tasks)
        if (t.channelId == channelId) list.arr.push_back(taskJson(t));
      Json root = Json::object(); root.set("tasks", list);
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "tasks" && method == "POST") {
      std::string title = trim(body.getStr("title"));
      if (title.empty() || title.size() > 200 || hasControl(title, false) ||
          !validUtf8(title))
        return featErr(out, 400, "Task title is not valid.");
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can add tasks.");
      std::string assigneeId = body.getStr("assigneeId");
      if (!assigneeId.empty() && !findUserLocked(assigneeId))
        return featErr(out, 400, "Assignee not found.");
      TaskItem task;
      task.id = makeId("t"); task.channelId = channelId; task.title = title;
      task.assigneeId = assigneeId; task.dueAt = body.getInt("dueAt");
      task.createdBy = user.id; task.created = nowMs();
      g_db.tasks.push_back(task);
      saveDbLocked();
      Json root = Json::object(); root.set("task", taskJson(task));
      out = jsonResponse(201, root);
      return true;
    }
    if (sub == "events" && method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can see those events.");
      Json list = Json::array();
      for (auto& e : g_db.events)
        if (e.channelId == channelId) list.arr.push_back(eventJson(e));
      Json root = Json::object(); root.set("events", list);
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "events" && method == "POST") {
      std::string title = trim(body.getStr("title"));
      std::string description = trim(body.getStr("description"));
      if (title.empty() || title.size() > 200 || hasControl(title, false) ||
          !validUtf8(title) || description.size() > 500 ||
          hasControl(description, true) || !validUtf8(description) ||
          body.getInt("startsAt") <= 0)
        return featErr(out, 400, "Event is not valid.");
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can add events.");
      EventItem event;
      event.id = makeId("ev"); event.channelId = channelId;
      event.title = title; event.startsAt = body.getInt("startsAt");
      event.description = description;
      event.createdBy = user.id; event.created = nowMs();
      g_db.events.push_back(event);
      saveDbLocked();
      Json root = Json::object(); root.set("event", eventJson(event));
      out = jsonResponse(201, root);
      return true;
    }
    if (sub == "bookmarks" && method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can see those bookmarks.");
      Json list = Json::array();
      for (auto& b : g_db.bookmarks)
        if (b.channelId == channelId) list.arr.push_back(bookmarkJson(b));
      Json root = Json::object(); root.set("bookmarks", list);
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "bookmarks" && method == "POST") {
      std::string label = trim(body.getStr("label"));
      std::string url = trim(body.getStr("url"));
      if (label.empty() || label.size() > 120 || hasControl(label, false) ||
          url.size() > 500 || hasControl(url, false) ||
          (url.rfind("http://", 0) != 0 && url.rfind("https://", 0) != 0))
        return featErr(out, 400, "Bookmark is not valid.");
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can add bookmarks.");
      Bookmark bookmark;
      bookmark.id = makeId("bm"); bookmark.channelId = channelId;
      bookmark.label = label; bookmark.url = url;
      bookmark.createdBy = user.id; bookmark.created = nowMs();
      g_db.bookmarks.push_back(bookmark);
      saveDbLocked();
      Json root = Json::object(); root.set("bookmark", bookmarkJson(bookmark));
      out = jsonResponse(201, root);
      return true;
    }
    if (sub == "bookmarks" && method == "DELETE") {
      std::string id = body.getStr("id");
      if (id.empty() && query.count("id")) id = query.at("id");
      std::lock_guard<std::mutex> lock(g_dbMutex);
      auto it = std::find_if(g_db.bookmarks.begin(), g_db.bookmarks.end(),
          [&](const Bookmark& b) {
            return b.id == id && b.channelId == channelId;
          });
      if (it == g_db.bookmarks.end())
        return featErr(out, 404, "Bookmark not found.");
      if (it->createdBy != user.id && !isModOrAbove(user))
        return featErr(out, 403, "Only the creator or a mod can do that.");
      g_db.bookmarks.erase(it);
      saveDbLocked();
      out = jsonResponse(200, okJson);
      return true;
    }
    return featErr(out, 405, "Method not allowed.");
  }
  if (parts.size() == 3 && parts[0] == "api" && parts[1] == "tasks") {
    std::string taskId = parts[2];
    if (method == "PATCH") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      TaskItem* task = nullptr;
      for (auto& t : g_db.tasks) if (t.id == taskId) task = &t;
      if (!task) return featErr(out, 404, "Task not found.");
      const Channel* channel = findChannelLocked(task->channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can edit that task.");
      if (body.find("done")) task->done = body.getBool("done");
      if (body.find("title")) {
        std::string title = trim(body.getStr("title"));
        if (title.empty() || title.size() > 200 || hasControl(title, false))
          return featErr(out, 400, "Task title is not valid.");
        task->title = title;
      }
      if (body.find("assigneeId")) {
        std::string assigneeId = body.getStr("assigneeId");
        if (!assigneeId.empty() && !findUserLocked(assigneeId))
          return featErr(out, 400, "Assignee not found.");
        task->assigneeId = assigneeId;
      }
      if (body.find("dueAt")) task->dueAt = body.getInt("dueAt");
      Json root = Json::object(); root.set("task", taskJson(*task));
      saveDbLocked();
      out = jsonResponse(200, root);
      return true;
    }
    if (method == "DELETE") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      auto it = std::find_if(g_db.tasks.begin(), g_db.tasks.end(),
          [&](const TaskItem& t) { return t.id == taskId; });
      if (it == g_db.tasks.end()) return featErr(out, 404, "Task not found.");
      const Channel* channel = findChannelLocked(it->channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can delete that task.");
      if (it->createdBy != user.id && it->assigneeId != user.id &&
          !isModOrAbove(user))
        return featErr(out, 403, "Only the creator, assignee or a mod can do that.");
      g_db.tasks.erase(it);
      saveDbLocked();
      out = jsonResponse(200, okJson);
      return true;
    }
  }
  if (parts.size() >= 3 && parts[0] == "api" && parts[1] == "events" &&
      parts[2] != "") {
    std::string eventId = parts[2];
    if (parts.size() == 4 && parts[3] == "rsvp" && method == "POST") {
      std::string going = body.getStr("going");
      if (going != "yes" && going != "no" && going != "maybe")
        return featErr(out, 400, "RSVP is not valid.");
      std::lock_guard<std::mutex> lock(g_dbMutex);
      EventItem* event = nullptr;
      for (auto& e : g_db.events) if (e.id == eventId) event = &e;
      if (!event) return featErr(out, 404, "Event not found.");
      const Channel* channel = findChannelLocked(event->channelId);
      if (!channel || !isChannelMemberLocked(*channel, user.id))
        return featErr(out, 403, "Only members can RSVP.");
      event->rsvps[user.id] = going;
      Json root = Json::object(); root.set("event", eventJson(*event));
      saveDbLocked();
      out = jsonResponse(200, root);
      return true;
    }
    if (parts.size() == 3 && method == "DELETE") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      auto it = std::find_if(g_db.events.begin(), g_db.events.end(),
          [&](const EventItem& e) { return e.id == eventId; });
      if (it == g_db.events.end()) return featErr(out, 404, "Event not found.");
      if (it->createdBy != user.id && !isModOrAbove(user))
        return featErr(out, 403, "Only the creator or a mod can do that.");
      g_db.events.erase(it);
      saveDbLocked();
      out = jsonResponse(200, okJson);
      return true;
    }
  }
  if (route == "/api/threads" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    std::set<std::string> rootIds;
    std::set<std::string> followed;
    for (auto& f : g_db.threadFollows)
      if (f.userId == user.id) { rootIds.insert(f.messageId); followed.insert(f.messageId); }
    for (auto& m : g_db.messages)
      if (!m.parentId.empty() && m.authorId == user.id && !m.deleted)
        rootIds.insert(m.parentId);
    Json list = Json::array();
    for (auto& m : g_db.messages) {
      if (!rootIds.count(m.id) || m.deleted) continue;
      if (!canAccessRoomLocked(user, m.room)) continue;
      Json decorated = decorateMessageLocked(m, user.id);
      decorated.set("following", Json::boolean(followed.count(m.id) > 0));
      list.arr.push_back(decorated);
    }
    Json root = Json::object(); root.set("threads", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (parts.size() == 4 && parts[0] == "api" && parts[1] == "threads" &&
      parts[3] == "follow" && method == "POST") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Message* msg = findMessageMutLocked(parts[2]);
    if (!msg || msg->deleted || !canAccessRoomLocked(user, msg->room))
      return featErr(out, 404, "Thread not found.");
    std::string rootId = msg->parentId.empty() ? msg->id : msg->parentId;
    bool want = body.find("following") ? body.getBool("following") : true;
    g_db.threadFollows.erase(std::remove_if(g_db.threadFollows.begin(),
        g_db.threadFollows.end(), [&](const ThreadFollow& f) {
          return f.userId == user.id && f.messageId == rootId;
        }), g_db.threadFollows.end());
    if (want) g_db.threadFollows.push_back({user.id, rootId});
    saveDbLocked();
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("following", Json::boolean(want));
    out = jsonResponse(200, root);
    return true;
  }
  if ((route == "/api/files" || route == "/api/files/gallery") &&
      method == "GET") {
    bool gallery = route == "/api/files/gallery";
    std::string room = query.count("room") ? query.at("room") : "";
    std::string q = toLower(query.count("q") ? query.at("q") : "");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!room.empty() && !canAccessRoomLocked(user, room))
      return featErr(out, 403, "No access to that room.");
    Json list = Json::array();
    for (auto& f : g_db.files) {
      if (!fileAccessLocked(user, f)) continue;
      Json fj = fileJson(f);
      if (gallery && !fj.getBool("image")) continue;
      if (!q.empty() && toLower(f.name).find(q) == std::string::npos) continue;
      if (!room.empty()) {
        bool inRoom = false;
        for (auto& m : g_db.messages) {
          if (m.room != room || m.deleted) continue;
          for (auto& a : m.attachments) if (a.id == f.id) inRoom = true;
        }
        if (!inRoom) continue;
      }
      fj.set("uploaderId", Json::string(f.uploaderId));
      fj.set("created", Json::number(static_cast<double>(f.created)));
      list.arr.push_back(fj);
    }
    Json root = Json::object(); root.set("files", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/storage" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    long long used = 0, count = 0;
    for (auto& f : g_db.files)
      if (f.uploaderId == user.id) { used += f.size; count++; }
    Json root = Json::object();
    root.set("usedBytes", Json::number(static_cast<double>(used)));
    root.set("quotaBytes", Json::number(100.0 * 1024 * 1024));
    root.set("files", Json::number(static_cast<double>(count)));
    out = jsonResponse(200, root);
    return true;
  }
  if (parts.size() == 4 && parts[0] == "api" && parts[1] == "reminders" &&
      parts[3] == "snooze" && method == "POST") {
    double minutes = 0;
    const Json* field = body.find("minutes");
    if (field && field->type == Json::Num) minutes = field->num;
    if (minutes <= 0 || minutes > 30 * 24 * 60)
      return featErr(out, 400, "Snooze time is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Reminder* reminder = nullptr;
    for (auto& r : g_db.reminders)
      if (r.id == parts[2] && r.userId == user.id) reminder = &r;
    if (!reminder) return featErr(out, 404, "Reminder not found.");
    reminder->done = false;
    reminder->fireAt = nowMs() + static_cast<long long>(minutes * 60000);
    Json root = Json::object(); root.set("reminder", reminderJson(*reminder));
    saveDbLocked();
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/ban" && method == "POST") {
    if (!isModOrAbove(user)) return featErr(out, 403, "Mods only.");
    std::string targetId = body.getStr("userId");
    bool banned = body.getBool("banned", true);
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* target = findUserMutLocked(targetId);
    if (!target || target->bot || targetId == user.id)
      return featErr(out, 400, "User not found.");
    if (target->role == "owner")
      return featErr(out, 403, "The owner cannot be banned.");
    if (!isOwner(user) && isAdminOrAbove(*target))
      return featErr(out, 403, "Only the owner can ban an admin.");
    target->banned = banned;
    if (banned) revokeUserAccessLocked(targetId);
    saveDbLocked();
    auditDetail(banned ? "user_banned" : "user_unbanned",
                "ip=" + req.ip + " user=" + user.username +
                " target=" + target->username);
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/admin/timeout" && method == "POST") {
    if (!isModOrAbove(user)) return featErr(out, 403, "Mods only.");
    std::string targetId = body.getStr("userId");
    double minutes = 0;
    const Json* field = body.find("minutes");
    if (field && field->type == Json::Num) minutes = field->num;
    if (minutes < 0 || minutes > 30 * 24 * 60)
      return featErr(out, 400, "Timeout is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* target = findUserMutLocked(targetId);
    if (!target || target->bot || targetId == user.id)
      return featErr(out, 400, "User not found.");
    if (target->role == "owner")
      return featErr(out, 403, "The owner cannot be timed out.");
    if (!isOwner(user) && isAdminOrAbove(*target))
      return featErr(out, 403, "Only the owner can time out an admin.");
    target->timeoutUntil = minutes > 0
        ? nowMs() + static_cast<long long>(minutes * 60000) : 0;
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("timeoutUntil",
             Json::number(static_cast<double>(target->timeoutUntil)));
    saveDbLocked();
    auditDetail("user_timeout", "ip=" + req.ip + " user=" + user.username +
                " target=" + target->username);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/role" && method == "POST") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    std::string targetId = body.getStr("userId");
    std::string role = body.getStr("role");
    if (role != "owner" && role != "admin" && role != "mod" && role != "member" &&
        role != "guest")
      return featErr(out, 400, "Role is not valid.");
    if ((role == "owner" || role == "admin") && user.role != "owner")
      return featErr(out, 403, "Only the owner can make an admin.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* target = findUserMutLocked(targetId);
    if (!target || target->bot) return featErr(out, 400, "User not found.");
    if (target->role == "owner" && user.role != "owner")
      return featErr(out, 403, "Only the owner can change the owner role.");
    if (isAdminOrAbove(*target) && user.role != "owner" &&
        target->id != user.id)
      return featErr(out, 403, "Only the owner can change an admin role.");
    target->role = role;
    syncAdminFlag(*target);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("user", publicUserLocked(*target, onlineUsers(), user.id));
    saveDbLocked();
    auditDetail("role_changed", "ip=" + req.ip + " user=" + user.username +
                " target=" + target->username + " role=" + role);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/wordfilter" && method == "GET") {
    if (!isModOrAbove(user)) return featErr(out, 403, "Mods only.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json root = Json::object();
    root.set("words", strListJson(g_db.wordFilter));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/wordfilter" &&
      (method == "POST" || method == "DELETE")) {
    if (!isModOrAbove(user)) return featErr(out, 403, "Mods only.");
    std::string word = toLower(trim(body.getStr("word")));
    if (word.empty() || word.size() > 60 || hasControl(word, false) ||
        !validUtf8(word))
      return featErr(out, 400, "Word is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    g_db.wordFilter.erase(std::remove(g_db.wordFilter.begin(),
                                      g_db.wordFilter.end(), word),
                          g_db.wordFilter.end());
    if (method == "POST") g_db.wordFilter.push_back(word);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("words", strListJson(g_db.wordFilter));
    saveDbLocked();
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/backup" && method == "GET") {
    if (!isOwner(user))
      return featErr(out, 403, "Only the owner can do that.");
    if (g_useMysql)
      return featErr(out, 501,
                     "MySQL backup is done with mysqldump, see SERVER.md.");
    std::string bytes;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      sqlExec("PRAGMA wal_checkpoint(TRUNCATE)");
      if (!readWholeFile(g_dbPath, bytes) || bytes.empty())
        return featErr(out, 500, "Server error.");
    }
    audit("backup_downloaded", req.ip, user.username);
    out.status = 200;
    out.body = bytes;
    out.contentType = "application/octet-stream";
    out.headers.push_back(
        {"Content-Disposition", "attachment; filename=\"hacko-backup.db\""});
    return true;
  }
  if (route == "/api/orgs" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (ensureOrgsLocked()) saveDbLocked();
    Json mine = Json::array();
    Json open = Json::array();
    for (auto& org : loadOrgsLocked()) {
      if (orgHasMember(org, user.id))
        mine.arr.push_back(orgJsonLocked(org, user, true));
      else if (!org.inviteOnly && user.role != "guest")
        open.arr.push_back(orgJsonLocked(org, user, false));
    }
    Json root = Json::object();
    root.set("orgs", mine);
    root.set("open", open);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/orgs" && method == "POST") {
    if (user.role == "guest")
      return featErr(out, 403, "Guests cannot create orgs.");
    if (!rateAllow("org-create:" + user.id, 30, 3600))
      return featErr(out, 429, "Slow down a bit.");
    if (!bodyFieldIs(body, "name", Json::Str) ||
        !bodyFieldIs(body, "inviteOnly", Json::Bool))
      return featErr(out, 400, "Org is not valid.");
    std::string name = trim(body.getStr("name"));
    if (!validOrgName(name))
      return featErr(out, 400, "Org name must be 1 to 60 characters.");
    Org created;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      ensureOrgsLocked();
      std::vector<Org> orgs = loadOrgsLocked();
      created.id = makeId("org");
      created.name = name;
      created.ownerId = user.id;
      created.inviteOnly = body.getBool("inviteOnly");
      created.members.push_back(user.id);
      created.created = nowMs();
      do {
        created.code = randomHex(8);
      } while ([&] {
        for (auto& org : orgs)
          if (org.code == created.code) return true;
        return false;
      }());
      orgs.push_back(created);
      saveOrgsLocked(orgs);
      saveDbLocked();
    }
    auditDetail("org_created", "ip=" + req.ip + " user=" +
                user.username + " org=" + created.id);
    Json root = Json::object();
    root.set("org", orgJsonLocked(created, user, true));
    out = jsonResponse(201, root);
    return true;
  }
  if (route == "/api/orgs/join" && method == "POST") {
    if (user.role == "guest")
      return featErr(out, 403, "Guests cannot join orgs.");
    if (!rateAllow("org-join:" + user.id, 30, 3600) ||
        !rateAllow("org-join-ip:" + clientIp(req), 60, 3600))
      return featErr(out, 429, "Slow down a bit.");
    std::string orgId = trim(body.getStr("orgId", body.getStr("id")));
    std::string code = toLower(trim(body.getStr("code")));
    Org joined;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      ensureOrgsLocked();
      std::vector<Org> orgs = loadOrgsLocked();
      Org* org = nullptr;
      for (auto& candidate : orgs) {
        if (!orgId.empty()) {
          if (candidate.id == orgId) org = &candidate;
        } else if (!code.empty() &&
                   constantTimeEqual(candidate.code, code)) {
          org = &candidate;
        }
      }
      if (!org) return featErr(out, 404, "Org not found.");
      if (!orgHasMember(*org, user.id)) {
        bool codeOk = !code.empty() &&
                      constantTimeEqual(org->code, code);
        if (org->inviteOnly && !codeOk)
          return featErr(out, 403,
              "That org is invite only. Use its join code or link.");
        org->members.push_back(user.id);
        saveOrgsLocked(orgs);
        saveDbLocked();
      }
      joined = *org;
    }
    auditDetail("org_joined", "ip=" + req.ip + " user=" +
                user.username + " org=" + joined.id);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("org", orgJsonLocked(joined, user, true));
    out = jsonResponse(200, root);
    return true;
  }
  if (parts.size() >= 3 && parts[0] == "api" && parts[1] == "orgs") {
    std::string orgId = parts[2];
    std::string sub = parts.size() >= 4 ? parts[3] : "";
    if (parts.size() > 4 || !validRoomId(orgId))
      return featErr(out, 404, "Org not found.");
    if (sub.empty() && method == "PATCH") {
      if (!bodyFieldIs(body, "name", Json::Str) ||
          !bodyFieldIs(body, "inviteOnly", Json::Bool))
        return featErr(out, 400, "Org is not valid.");
      std::string name = trim(body.getStr("name"));
      if (body.find("name") && !validOrgName(name))
        return featErr(out, 400,
                       "Org name must be 1 to 60 characters.");
      Org updated;
      bool renamedDefault = false;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        ensureOrgsLocked();
        std::vector<Org> orgs = loadOrgsLocked();
        Org* org = nullptr;
        for (auto& candidate : orgs)
          if (candidate.id == orgId) org = &candidate;
        if (!org) return featErr(out, 404, "Org not found.");
        const User* fresh = findUserLocked(user.id);
        bool allowed = orgId == kDefaultOrgId
            ? (fresh && isAdminOrAbove(*fresh))
            : org->ownerId == user.id;
        if (!allowed)
          return featErr(out, 403, "Only the org owner can do that.");
        if (body.find("name")) {
          org->name = name;
          if (orgId == kDefaultOrgId) {
            g_db.workspaceName = name;
            renamedDefault = true;
          }
        }
        if (body.find("inviteOnly"))
          org->inviteOnly = body.getBool("inviteOnly");
        updated = *org;
        saveOrgsLocked(orgs);
        saveDbLocked();
      }
      auditDetail("org_updated", "ip=" + req.ip + " user=" +
                  user.username + " org=" + orgId);
      if (renamedDefault) {
        Json data = Json::object();
        std::lock_guard<std::mutex> lock(g_dbMutex);
        data.set("workspace", workspaceJsonLocked());
        broadcast("workspace_updated", data, nullptr);
      }
      Json root = Json::object();
      root.set("org", orgJsonLocked(updated, user, true));
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "remove" && method == "POST") {
      std::string targetId =
          trim(body.getStr("userId", body.getStr("id")));
      Org updated;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        ensureOrgsLocked();
        std::vector<Org> orgs = loadOrgsLocked();
        Org* org = nullptr;
        for (auto& candidate : orgs)
          if (candidate.id == orgId) org = &candidate;
        if (!org) return featErr(out, 404, "Org not found.");
        if (orgId == kDefaultOrgId)
          return featErr(out, 400,
              "People cannot be removed from the default org.");
        if (org->ownerId != user.id)
          return featErr(out, 403, "Only the org owner can do that.");
        if (targetId == org->ownerId)
          return featErr(out, 400, "The org owner cannot be removed.");
        if (!containsId(org->members, targetId))
          return featErr(out, 404, "That user is not in the org.");
        org->members.erase(
            std::remove(org->members.begin(), org->members.end(),
                        targetId),
            org->members.end());
        stripOrgChannelMembersLocked(orgId, targetId);
        updated = *org;
        saveOrgsLocked(orgs);
        saveDbLocked();
      }
      auditDetail("org_member_removed", "ip=" + req.ip + " user=" +
                  user.username + " org=" + orgId +
                  " target=" + targetId);
      Json root = Json::object();
      root.set("ok", Json::boolean(true));
      root.set("org", orgJsonLocked(updated, user, true));
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "leave" && method == "POST") {
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        ensureOrgsLocked();
        std::vector<Org> orgs = loadOrgsLocked();
        Org* org = nullptr;
        for (auto& candidate : orgs)
          if (candidate.id == orgId) org = &candidate;
        if (!org) return featErr(out, 404, "Org not found.");
        if (orgId == kDefaultOrgId)
          return featErr(out, 400, "You cannot leave the default org.");
        if (org->ownerId == user.id)
          return featErr(out, 400, "The org owner cannot leave.");
        if (!containsId(org->members, user.id))
          return featErr(out, 400, "You are not in that org.");
        org->members.erase(
            std::remove(org->members.begin(), org->members.end(),
                        user.id),
            org->members.end());
        stripOrgChannelMembersLocked(orgId, user.id);
        saveOrgsLocked(orgs);
        saveDbLocked();
      }
      auditDetail("org_left", "ip=" + req.ip + " user=" +
                  user.username + " org=" + orgId);
      Json root = Json::object();
      root.set("ok", Json::boolean(true));
      root.set("orgId", Json::string(orgId));
      out = jsonResponse(200, root);
      return true;
    }
    if (sub == "members" && method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      ensureOrgsLocked();
      std::vector<Org> orgs = loadOrgsLocked();
      const Org* org = findOrgIn(orgs, orgId);
      if (!org) return featErr(out, 404, "Org not found.");
      if (!orgHasMember(*org, user.id))
        return featErr(out, 403, "Only org members can see that.");
      auto online = onlineUsers();
      Json members = Json::array();
      for (auto& id : org->members) {
        const User* member = findUserLocked(id);
        if (!member) continue;
        Json j = publicUserLocked(*member, online);
        j.set("isOwner", Json::boolean(org->ownerId == id));
        members.arr.push_back(j);
      }
      Json root = Json::object();
      root.set("orgId", Json::string(orgId));
      root.set("ownerId", Json::string(org->ownerId));
      root.set("members", members);
      out = jsonResponse(200, root);
      return true;
    }
    return featErr(out, 404, "Org not found.");
  }
  if (route == "/api/invites" && method == "POST") {
    if (!rateAllow("invite:" + user.id, 60, 3600))
      return featErr(out, 429, "Slow down a bit.");
    if (user.role == "guest")
      return featErr(out, 403, "Guests cannot create invites.");
    std::string channelId = body.getStr("channelId");
    std::string orgId = trim(body.getStr("orgId"));
    long long maxUses = body.getInt("maxUses");
    double expiresHours = 0;
    const Json* field = body.find("expiresHours");
    if (field && field->type == Json::Num) expiresHours = field->num;
    long long expiresAt = body.getInt("expiresAt");
    if (expiresAt <= 0 && body.getInt("expiresInSec") > 0)
      expiresAt = nowMs() + body.getInt("expiresInSec") * 1000LL;
    if (expiresAt <= 0 && expiresHours > 0)
      expiresAt = nowMs() +
          static_cast<long long>(expiresHours * 3600000);
    if (maxUses < 0 || expiresHours < 0)
      return featErr(out, 400, "Invite is not valid.");
    if (maxUses <= 0) maxUses = 25;
    if (maxUses > 100) maxUses = 100;
    Invite invite;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      ensureOrgsLocked();
      if (!channelId.empty()) {
        const Channel* channel = findChannelLocked(channelId);
        if (!channel) return featErr(out, 404, "Channel not found.");
        std::string channelOrg = channelOrgIdLocked(channelId);
        if (!orgId.empty() && orgId != channelOrg)
          return featErr(out, 400,
              "That channel is not in that org.");
        orgId = channelOrg;
        if (orgId != kDefaultOrgId &&
            !isOrgMemberLocked(orgId, user.id))
          return featErr(out, 403, "Only org members can do that.");
        if (!isModOrAbove(user) && channel->createdBy != user.id)
          return featErr(out, 403,
              "Only a mod, admin or the channel creator can create "
              "invite links.");
      } else if (!orgId.empty() && orgId != kDefaultOrgId) {
        // Org invite: any org member can share one, they already
        // hold the org join code.
        std::vector<Org> orgs = loadOrgsLocked();
        if (!findOrgIn(orgs, orgId))
          return featErr(out, 404, "Org not found.");
        if (!isOrgMemberLocked(orgId, user.id))
          return featErr(out, 403, "Only org members can do that.");
      } else if (!isModOrAbove(user)) {
        return featErr(out, 403,
            "Only a mod or admin can create workspace invites.");
      }
      if (orgId.empty()) orgId = kDefaultOrgId;
      invite.code = randomHex(16);
      invite.channelId = channelId;
      invite.orgId = orgId;
      invite.createdBy = user.id;
      invite.maxUses = maxUses;
      invite.uses = 0;
      invite.expiresAt = capFutureTimeMs(expiresAt,
          7LL * 24 * 3600 * 1000, 30LL * 24 * 3600 * 1000);
      invite.created = nowMs();
      g_db.invites.push_back(invite);
      saveDbLocked();
    }
    Json root = Json::object();
    root.set("invite", inviteJson(invite));
    root.set("code", Json::string(invite.code));
    root.set("url", Json::string("/invite/" + invite.code));
    out = jsonResponse(201, root);
    return true;
  }
  if (route == "/api/invites" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& invite : g_db.invites)
      if (invite.createdBy == user.id || isAdminOrAbove(user))
        list.arr.push_back(inviteJson(invite));
    Json root = Json::object(); root.set("invites", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (parts.size() >= 3 && parts[0] == "api" && parts[1] == "invites") {
    std::string code = parts[2];
    if (parts.size() == 3 && method == "DELETE") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      auto it = std::find_if(g_db.invites.begin(), g_db.invites.end(),
          [&](const Invite& i) { return i.code == code; });
      if (it == g_db.invites.end())
        return featErr(out, 404, "Invite not found.");
      if (it->createdBy != user.id && !isAdminOrAbove(user))
        return featErr(out, 403, "Only the creator or an admin can do that.");
      g_db.invites.erase(it);
      saveDbLocked();
      out = jsonResponse(200, okJson);
      return true;
    }
    if (parts.size() == 4 && parts[3] == "join" && method == "POST") {
      if (!rateAllow("invite-join:" + user.id, 30, 3600) ||
          !rateAllow("invite-join-ip:" + clientIp(req), 60, 3600))
        return featErr(out, 429, "Slow down a bit.");
      Channel updated;
      Json welcomeMsg;
      bool hasWelcome = false;
      Response res;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        ensureOrgsLocked();
        Invite* invite = nullptr;
        for (auto& i : g_db.invites) if (i.code == code) invite = &i;
        if (!invite) return featErr(out, 404, "Invite not found.");
        Channel* channel = invite->channelId.empty()
            ? nullptr : findChannelMutLocked(invite->channelId);
        if (!invite->channelId.empty() && !channel)
          return featErr(out, 404, "Channel not found.");
        std::string orgId = !invite->orgId.empty()
            ? invite->orgId
            : channelOrgIdLocked(invite->channelId);
        if (orgId != kDefaultOrgId && user.role == "guest")
          return featErr(out, 403, "Guests cannot join orgs.");
        bool alreadyUsed = false;
        if (channel) {
          alreadyUsed = containsId(channel->members, user.id);
        } else if (orgId != kDefaultOrgId &&
                   isOrgMemberLocked(orgId, user.id)) {
          alreadyUsed = true;
        } else {
          for (auto& extra : g_db.extras)
            if (extra.kind == "invite_use" &&
                extra.ownerId == user.id && extra.targetId == code)
              alreadyUsed = true;
        }
        if (!alreadyUsed) {
          if (invite->expiresAt > 0 && invite->expiresAt <= nowMs())
            return featErr(out, 403, "That invite has expired.");
          if (invite->maxUses > 0 && invite->uses >= invite->maxUses)
            return featErr(out, 403, "That invite has been used up.");
          invite->uses++;
          addOrgMemberLocked(orgId, user.id);
          if (channel) {
            materializeMembersLocked(*channel);
            if (!containsId(channel->members, user.id)) {
              channel->members.push_back(user.id);
              if (!g_db.workspaceWelcome.empty()) {
                welcomeMsg =
                    botMessageLocked(channel->id, g_db.workspaceWelcome);
                hasWelcome = true;
              }
            }
          } else {
            Extra used;
            used.id = makeId("x");
            used.kind = "invite_use";
            used.ownerId = user.id;
            used.targetId = code;
            used.dataJson = "{}";
            used.created = used.updated = nowMs();
            g_db.extras.push_back(used);
          }
        } else {
          // Already in the channel or org: still make sure the org
          // membership is there, without spending another use.
          addOrgMemberLocked(orgId, user.id);
        }
        if (channel) updated = *channel;
        saveDbLocked();
        Json root = Json::object();
        root.set("ok", Json::boolean(true));
        if (channel)
          root.set("channel", channelJsonLocked(*channel, user));
        else
          root.set("channel", Json());
        std::vector<Org> orgs = loadOrgsLocked();
        const Org* org = findOrgIn(orgs, orgId);
        root.set("org", org ? orgJsonLocked(*org, user, true) : Json());
        res = jsonResponse(200, root);
      }
      if (hasWelcome) {
        Json data = Json::object(); data.set("message", welcomeMsg);
        broadcastToRoom("message", data, updated.id);
      }
      if (!updated.id.empty())
        broadcastChannel("channel_updated", updated, user);
      out = res;
      return true;
    }
  }
  if (route == "/api/workspace" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json root = Json::object();
    root.set("workspace", workspaceJsonLocked());
    Json flat = workspaceJsonLocked();
    for (auto& kv : flat.obj) root.set(kv.first, kv.second);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/workspace" && method == "PATCH") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    std::unique_lock<std::mutex> lock(g_dbMutex);
    if (body.find("name")) {
      std::string name = trim(body.getStr("name"));
      if (name.empty() || name.size() > 60 || hasControl(name, false) ||
          !validUtf8(name))
        return featErr(out, 400, "Workspace name is not valid.");
      g_db.workspaceName = name;
    }
    if (body.find("icon")) {
      std::string icon = trim(body.getStr("icon"));
      if (icon.size() > 200 || hasControl(icon, false) || !validUtf8(icon))
        return featErr(out, 400, "Workspace icon is not valid.");
      g_db.workspaceIcon = icon;
    }
    if (body.find("welcomeMessage")) {
      std::string welcome = trim(body.getStr("welcomeMessage"));
      if (welcome.size() > 500 || hasControl(welcome, true) ||
          !validUtf8(welcome))
        return featErr(out, 400, "Welcome message is not valid.");
      g_db.workspaceWelcome = welcome;
    }
    if (body.find("inviteOnly")) {
      const Json* flag = body.find("inviteOnly");
      if (!flag || flag->type != Json::Bool)
        return featErr(out, 400, "Invite only must be on or off.");
      g_db.workspaceInviteOnlySet = true;
      g_db.workspaceInviteOnly = flag->b;
      Json data = Json::object();
      data.set("inviteOnly", Json::boolean(flag->b));
      bool found = false;
      for (auto& extra : g_db.extras) {
        if (extra.kind == "__kv" &&
            extra.id == "workspace_invite_only") {
          extra.dataJson = jsonStringify(data);
          extra.updated = nowMs();
          found = true;
        }
      }
      if (!found) {
        Extra extra;
        extra.id = "workspace_invite_only";
        extra.kind = "__kv";
        extra.dataJson = jsonStringify(data);
        extra.created = extra.updated = nowMs();
        g_db.extras.push_back(extra);
      }
      audit(flag->b ? "invite_only_on" : "invite_only_off", req.ip,
            user.username);
    }
    // Default org name follows the workspace name.
    ensureOrgsLocked();
    Json root = Json::object();
    root.set("workspace", workspaceJsonLocked());
    saveDbLocked();
    out = jsonResponse(200, root);
    lock.unlock();
    broadcast("workspace_updated", root, nullptr);
    return true;
  }
  if (route == "/api/commands" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& cmd : g_db.commands) {
      Json j = Json::object();
      j.set("id", Json::string(cmd.id)); j.set("name", Json::string(cmd.name));
      j.set("response", Json::string(cmd.response));
      j.set("createdBy", Json::string(cmd.createdBy));
      list.arr.push_back(j);
    }
    Json root = Json::object(); root.set("commands", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/commands" && method == "POST") {
    if (!isModOrAbove(user)) return featErr(out, 403, "Mods only.");
    std::string name = toLower(trim(body.getStr("name")));
    if (!name.empty() && name[0] == '/') name = name.substr(1);
    std::string response = trim(body.getStr("response"));
    bool nameOk = !name.empty() && name.size() <= 32;
    for (char c : name) {
      bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                c == '_' || c == '-';
      if (!ok) nameOk = false;
    }
    if (!nameOk || response.empty() || response.size() > 1000 ||
        hasControl(response, true) || !validUtf8(response))
      return featErr(out, 400, "Command is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    for (auto& cmd : g_db.commands)
      if (cmd.name == name)
        return featErr(out, 409, "That command already exists.");
    SlashCommand cmd;
    cmd.id = makeId("cmd"); cmd.name = name; cmd.response = response;
    cmd.createdBy = user.id; cmd.created = nowMs();
    g_db.commands.push_back(cmd);
    saveDbLocked();
    Json j = Json::object();
    j.set("id", Json::string(cmd.id)); j.set("name", Json::string(cmd.name));
    j.set("response", Json::string(cmd.response));
    Json root = Json::object(); root.set("command", j);
    out = jsonResponse(201, root);
    return true;
  }
  if ((route == "/api/commands" && method == "DELETE") ||
      (parts.size() == 3 && parts[0] == "api" && parts[1] == "commands" &&
       method == "DELETE")) {
    if (!isModOrAbove(user)) return featErr(out, 403, "Mods only.");
    std::string id = parts.size() == 3 ? parts[2] : body.getStr("id");
    std::string name = toLower(trim(body.getStr("name")));
    std::lock_guard<std::mutex> lock(g_dbMutex);
    auto it = std::find_if(g_db.commands.begin(), g_db.commands.end(),
        [&](const SlashCommand& c) {
          return (!id.empty() && (c.id == id || c.name == id)) ||
                 (!name.empty() && c.name == name);
        });
    if (it == g_db.commands.end())
      return featErr(out, 404, "Command not found.");
    g_db.commands.erase(it);
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/autoreplies" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& reply : g_db.autoreplies) {
      Json j = Json::object();
      j.set("id", Json::string(reply.id));
      j.set("keyword", Json::string(reply.keyword));
      j.set("response", Json::string(reply.response));
      j.set("createdBy", Json::string(reply.createdBy));
      list.arr.push_back(j);
    }
    Json root = Json::object(); root.set("autoreplies", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/autoreplies" && method == "POST") {
    if (!isModOrAbove(user)) return featErr(out, 403, "Mods only.");
    std::string keyword = trim(body.getStr("keyword"));
    std::string response = trim(body.getStr("response"));
    if (keyword.empty() || keyword.size() > 60 || hasControl(keyword, false) ||
        response.empty() || response.size() > 1000 ||
        hasControl(response, true) || !validUtf8(response))
      return featErr(out, 400, "Autoreply is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Autoreply reply;
    reply.id = makeId("ar"); reply.keyword = keyword; reply.response = response;
    reply.createdBy = user.id; reply.created = nowMs();
    g_db.autoreplies.push_back(reply);
    saveDbLocked();
    Json j = Json::object();
    j.set("id", Json::string(reply.id));
    j.set("keyword", Json::string(reply.keyword));
    j.set("response", Json::string(reply.response));
    Json root = Json::object(); root.set("autoreply", j);
    out = jsonResponse(201, root);
    return true;
  }
  if ((route == "/api/autoreplies" && method == "DELETE") ||
      (parts.size() == 3 && parts[0] == "api" && parts[1] == "autoreplies" &&
       method == "DELETE")) {
    if (!isModOrAbove(user)) return featErr(out, 403, "Mods only.");
    std::string id = parts.size() == 3 ? parts[2] : body.getStr("id");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    auto it = std::find_if(g_db.autoreplies.begin(), g_db.autoreplies.end(),
        [&](const Autoreply& r) { return r.id == id; });
    if (it == g_db.autoreplies.end())
      return featErr(out, 404, "Autoreply not found.");
    g_db.autoreplies.erase(it);
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/keyword-alerts" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& alert : g_db.keywordAlerts)
      if (alert.userId == user.id) {
        Json j = Json::object();
        j.set("id", Json::string(alert.id));
        j.set("keyword", Json::string(alert.keyword));
        list.arr.push_back(j);
      }
    Json root = Json::object(); root.set("alerts", list);
    root.set("keywordAlerts", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/keyword-alerts" && method == "POST") {
    std::string keyword = trim(body.getStr("keyword"));
    if (keyword.empty() || keyword.size() > 60 || hasControl(keyword, false) ||
        !validUtf8(keyword))
      return featErr(out, 400, "Keyword is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    KeywordAlert alert;
    alert.id = makeId("ka"); alert.userId = user.id; alert.keyword = keyword;
    g_db.keywordAlerts.push_back(alert);
    saveDbLocked();
    Json j = Json::object();
    j.set("id", Json::string(alert.id));
    j.set("keyword", Json::string(alert.keyword));
    Json root = Json::object(); root.set("alert", j);
    out = jsonResponse(201, root);
    return true;
  }
  if ((route == "/api/keyword-alerts" && method == "DELETE") ||
      (parts.size() == 3 && parts[0] == "api" &&
       parts[1] == "keyword-alerts" && method == "DELETE")) {
    std::string id = parts.size() == 3 ? parts[2] : body.getStr("id");
    std::string keyword = trim(body.getStr("keyword"));
    std::lock_guard<std::mutex> lock(g_dbMutex);
    size_t before = g_db.keywordAlerts.size();
    g_db.keywordAlerts.erase(std::remove_if(g_db.keywordAlerts.begin(),
        g_db.keywordAlerts.end(), [&](const KeywordAlert& a) {
          return a.userId == user.id &&
                 ((!id.empty() && a.id == id) ||
                  (!keyword.empty() && a.keyword == keyword));
        }), g_db.keywordAlerts.end());
    if (g_db.keywordAlerts.size() == before)
      return featErr(out, 404, "Keyword alert not found.");
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/emoji" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& e : g_db.emoji) {
      Json j = Json::object();
      j.set("name", Json::string(e.name));
      j.set("fileId", Json::string(e.fileId));
      j.set("url", Json::string("/api/files/" + e.fileId));
      j.set("createdBy", Json::string(e.createdBy));
      list.arr.push_back(j);
    }
    Json root = Json::object(); root.set("emoji", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/emoji" && method == "POST") {
    std::string name = toLower(trim(body.getStr("name")));
    if (name.size() >= 2 && name.front() == ':' && name.back() == ':')
      name = name.substr(1, name.size() - 2);
    std::string fileId = body.getStr("fileId");
    bool nameOk = !name.empty() && name.size() <= 32;
    for (char c : name) {
      bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                c == '_' || c == '-';
      if (!ok) nameOk = false;
    }
    if (!nameOk) return featErr(out, 400, "Emoji name is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    const FileMeta* file = nullptr;
    for (auto& f : g_db.files) if (f.id == fileId) file = &f;
    if (!file || !fileAccessLocked(user, *file))
      return featErr(out, 400, "Emoji image not found.");
    size_t dot = file->name.rfind('.');
    if (dot == std::string::npos ||
        !isImageExt(toLower(file->name.substr(dot + 1))))
      return featErr(out, 400, "Emoji must be an image.");
    for (auto& e : g_db.emoji)
      if (e.name == name)
        return featErr(out, 409, "That emoji already exists.");
    CustomEmoji emoji;
    emoji.name = name; emoji.fileId = fileId;
    emoji.createdBy = user.id; emoji.created = nowMs();
    g_db.emoji.push_back(emoji);
    saveDbLocked();
    Json j = Json::object();
    j.set("name", Json::string(name));
    j.set("fileId", Json::string(fileId));
    j.set("url", Json::string("/api/files/" + fileId));
    Json root = Json::object(); root.set("emoji", j);
    out = jsonResponse(201, root);
    return true;
  }
  if (parts.size() == 3 && parts[0] == "api" && parts[1] == "emoji" &&
      method == "DELETE") {
    std::string name = toLower(parts[2]);
    std::lock_guard<std::mutex> lock(g_dbMutex);
    auto it = std::find_if(g_db.emoji.begin(), g_db.emoji.end(),
        [&](const CustomEmoji& e) { return e.name == name; });
    if (it == g_db.emoji.end()) return featErr(out, 404, "Emoji not found.");
    if (it->createdBy != user.id && !isAdminOrAbove(user))
      return featErr(out, 403, "Only the creator or an admin can do that.");
    g_db.emoji.erase(it);
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/saved-searches" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& search : g_db.savedSearches)
      if (search.userId == user.id) {
        Json j = Json::object();
        j.set("id", Json::string(search.id));
        j.set("q", Json::string(search.q));
        list.arr.push_back(j);
      }
    Json root = Json::object(); root.set("searches", list);
    root.set("savedSearches", list);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/saved-searches" && method == "POST") {
    std::string q = trim(body.getStr("q"));
    if (q.empty() || q.size() > 200 || hasControl(q, false) || !validUtf8(q))
      return featErr(out, 400, "Search is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    SavedSearch search;
    search.id = makeId("ss"); search.userId = user.id; search.q = q;
    g_db.savedSearches.push_back(search);
    saveDbLocked();
    Json j = Json::object();
    j.set("id", Json::string(search.id)); j.set("q", Json::string(search.q));
    Json root = Json::object(); root.set("search", j);
    out = jsonResponse(201, root);
    return true;
  }
  if ((route == "/api/saved-searches" && method == "DELETE") ||
      (parts.size() == 3 && parts[0] == "api" &&
       parts[1] == "saved-searches" && method == "DELETE")) {
    std::string id = parts.size() == 3 ? parts[2] : body.getStr("id");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    auto it = std::find_if(g_db.savedSearches.begin(), g_db.savedSearches.end(),
        [&](const SavedSearch& s) {
          return s.id == id && s.userId == user.id;
        });
    if (it == g_db.savedSearches.end())
      return featErr(out, 404, "Saved search not found.");
    g_db.savedSearches.erase(it);
    saveDbLocked();
    out = jsonResponse(200, okJson);
    return true;
  }
  if (route == "/api/unfurl" && method == "POST") {
    if (!rateAllow("unfurl:" + user.id, 30, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string url = trim(body.getStr("url"));
    std::string title, description, finalUrl;
    std::string error = unfurlUrl(url, title, description, finalUrl);
    if (!error.empty()) return featErr(out, 400, error);
    Json root = Json::object();
    root.set("url", Json::string(finalUrl));
    root.set("title", Json::string(title));
    root.set("description", Json::string(description));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/call/config" && method == "GET") {
    if (user.role == "guest")
      return featErr(out, 403, "Guests cannot use call relay.");
    if (!rateAllow("call-config:" + user.id, 60, 60, clientIp(req)))
      return featErr(out, 429, "Slow down a bit.");
    Json servers = Json::array();
    if (!g_turnHost.empty() && !g_turnSecret.empty() && g_turnReady) {
      // Own STUN and TURN only, with a time limited credential tied
      // to this signed in user. The secret never leaves the server.
      long long ttl = 3600;
      const char* ttlEnv = std::getenv("HACKO_TURN_TTL");
      if (ttlEnv && *ttlEnv) {
        long long want = std::atoll(ttlEnv);
        if (want >= 60 && want <= 86400) ttl = want;
      }
      std::string userPart = user.id;
      for (char& c : userPart)
        if (c == ':' || c == ' ') c = '-';
      std::string username =
          std::to_string(nowSec() + ttl) + ":" + userPart;
      unsigned char mac[EVP_MAX_MD_SIZE];
      unsigned int macLen = 0;
      HMAC(EVP_sha1(), g_turnSecret.data(),
           static_cast<int>(g_turnSecret.size()),
           reinterpret_cast<const unsigned char*>(username.data()),
           username.size(), mac, &macLen);
      std::string credential =
          b64Encode(std::string(reinterpret_cast<char*>(mac), macLen));
      std::string base = g_turnHost + ":" + std::to_string(g_turnPort);
      Json stunEntry = Json::object();
      Json stunUrls = Json::array();
      stunUrls.arr.push_back(Json::string("stun:" + base));
      stunEntry.set("urls", stunUrls);
      servers.arr.push_back(stunEntry);
      Json turnEntry = Json::object();
      Json turnUrls = Json::array();
      turnUrls.arr.push_back(
          Json::string("turn:" + base + "?transport=udp"));
      turnUrls.arr.push_back(
          Json::string("turn:" + base + "?transport=tcp"));
      turnEntry.set("urls", turnUrls);
      turnEntry.set("username", Json::string(username));
      turnEntry.set("credential", Json::string(credential));
      servers.arr.push_back(turnEntry);
    }
    Json root = Json::object();
    root.set("iceServers", servers);
    bool turnOn = !g_turnHost.empty() && !g_turnSecret.empty() &&
                  g_turnReady;
    Json turn = Json::object();
    turn.set("on", Json::boolean(turnOn));
    turn.set("host", Json::string(turnOn ? g_turnHost : ""));
    turn.set("port", Json::number(g_turnPort));
    turn.set("scope", Json::string(turnOn ? g_turnScope : ""));
    Json turnShield = Json::object();
    turnShield.set("on", Json::boolean(true));
    turnShield.set("goService", Json::number(
        g_swarmReady ? swarmPortNum() : 0));
    turn.set("shield", turnShield);
    root.set("turn", turn);
    Json shield = Json::object();
    shield.set("on", Json::boolean(true));
    shield.set("level", Json::string(shieldLevel()));
    shield.set("goService", Json::number(
        g_swarmReady ? swarmPortNum() : 0));
    root.set("swarmShield", shield);
    Json relay = Json::object();
    relay.set("on", Json::boolean(true));
    relay.set("path", Json::string("/api/call/relay"));
    root.set("relay", relay);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/call/relay" && method == "GET") {
    if (user.role == "guest" || user.banned)
      return featErr(out, 403, "Guests cannot use call relay.");
    if (toLower(req.header("upgrade")) != "websocket" ||
        req.header("sec-websocket-key").empty())
      return featErr(out, 400, "Call relay needs a WebSocket.");
    if (!checkOrigin(req))
      return featErr(out, 403, "Bad request.");
    std::string room = query.count("room") ? query.at("room") : "";
    std::string callId = query.count("callId") ? query.at("callId") : "";
    auto cleanId = [](const std::string& v) {
      if (v.empty() || v.size() > 80) return false;
      for (char c : v) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
        if (!ok) return false;
      }
      return true;
    };
    if (!cleanId(room) || !cleanId(callId))
      return featErr(out, 400, "Call relay room is not valid.");
    if (!loadtestOk(req.ip, req.header("x-hacko-loadtest")) &&
        !rateAllow("call-relay:" + user.id, 30, 60, clientIp(req)))
      return featErr(out, 429, "Slow down a bit.");
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!isJoinedRoomLocked(user, room))
        return featErr(out, 403, "Not a member of that channel.");
      if (room.rfind("dm.", 0) == 0) {
        auto parts = dmAudience(room);
        std::string other = parts.size() == 2
            ? (parts[0] == user.id ? parts[1] : parts[0]) : "";
        if (other.empty() || eitherBlockedLocked(user.id, other))
          return featErr(out, 403, "You cannot call this user.");
      }
    }
    {
      std::lock_guard<std::mutex> lock(g_relayMutex);
      int inCall = 0, mine = 0;
      for (auto& c : g_relayClients) {
        if (c->room == room && c->callId == callId) inCall++;
        if (c->userId == user.id) mine++;
      }
      if (g_relayClients.size() >= 2000 || inCall >= 12 || mine >= 4)
        return featErr(out, 429, "Call relay is full.");
    }
    out = Response();
    out.isWs = true;
    out.wsUserId = user.id;
    out.wsRoom = room;
    out.wsCallId = callId;
    return true;
  }
  if (route == "/api/call/inbox" && method == "GET") {
    if (!rateAllow("call-inbox:" + user.id, 600, 60, clientIp(req)))
      return featErr(out, 429, "Slow down a bit.");
    long long after = query.count("after")
        ? std::atoll(query.at("after").c_str()) : 0;
    Json signals = Json::array();
    long long latest = after;
    {
      std::lock_guard<std::mutex> lock(g_sseMutex);
      long long cutoff = nowMs() - 90000;
      auto& list = g_signalInbox[user.id];
      list.erase(std::remove_if(list.begin(), list.end(),
          [&](const InboxSignal& s) { return s.ts < cutoff; }),
          list.end());
      for (auto& s : list) {
        if (s.id > latest) latest = s.id;
        if (s.id > after) signals.arr.push_back(s.payload);
      }
    }
    Json root = Json::object();
    root.set("signals", signals);
    root.set("latest", Json::number(static_cast<double>(latest)));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/call/signal" && method == "POST") {
    if (!rateAllow("call:" + user.id, 300, 60, clientIp(req)))
      return featErr(out, 429, "Slow down a bit.");
    {
      std::string earlyKind = body.getStr("kind");
      std::string earlyTo = body.getStr("toUserId");
      if ((earlyKind == "ring" || earlyKind == "offer") &&
          (!rateAllow("call-ring:" + user.id, 20, 60, clientIp(req)) ||
           (!earlyTo.empty() &&
            !rateAllow("call-ring-pair:" + user.id + ":" + earlyTo,
                       10, 60))))
        return featErr(out, 429, "Slow down a bit.");
    }
    std::string toUserId = body.getStr("toUserId");
    std::string kind = body.getStr("kind");
    std::string room = body.getStr("room");
    static const char* kinds[] = {"offer", "answer", "ice", "hangup", "ring",
        "ring-ack", "accept", "decline", "join", "leave", "end", "screen-start",
        "screen-stop", "huddle-join", "huddle-leave", "raise-hand",
        "call-reaction", "call-chat"};
    bool kindOk = false;
    for (auto* k : kinds) if (kind == k) kindOk = true;
    if (!kindOk) return featErr(out, 400, "Call signal is not valid.");
    const Json* data = body.find("data");
    std::string dataText = data ? jsonStringify(*data) : "null";
    if (dataText.size() > 64000)
      return featErr(out, 400, "Call signal is too large.");
    std::vector<std::string> only;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (toUserId.empty()) {
        // Room-scoped signals (raise hand, reaction, call chat) have no
        // single target. Sender must be in the room; relay to the other
        // members only, never outside a private channel.
        bool roomKind = kind == "raise-hand" || kind == "call-reaction" ||
                        kind == "call-chat" || kind == "huddle-join" ||
                        kind == "huddle-leave" || kind == "ring" ||
                        kind == "end";
        if (!roomKind || room.empty())
          return featErr(out, 400, "User not found.");
        if (!isJoinedRoomLocked(user, room))
          return featErr(out, 403, "Not a member of that channel.");
        if (room.rfind("dm.", 0) == 0) {
          for (auto& id : dmAudience(room))
            if (id != user.id && !eitherBlockedLocked(user.id, id))
              only.push_back(id);
          if (only.empty())
            return featErr(out, 403, "You cannot call this user.");
        } else {
          const Channel* c = findChannelLocked(room);
          if (!c) return featErr(out, 400, "Channel not found.");
          for (auto& id : effectiveMembersLocked(*c))
            if (id != user.id && !eitherBlockedLocked(user.id, id))
              only.push_back(id);
        }
      } else {
        const User* target = findUserLocked(toUserId);
        if (!target || target->bot || toUserId == user.id)
          return featErr(out, 400, "User not found.");
        if (target->banned)
          return featErr(out, 403, "You cannot call this user.");
        if (eitherBlockedLocked(user.id, toUserId))
          return featErr(out, 403, "You cannot call this user.");
        if (room.empty() &&
            (user.role == "guest" || target->role == "guest"))
          return featErr(out, 403,
                         "Guests must call from a DM or channel.");
        // Group calls: both sides must be members of the channel.
        // DM calls: room, if given, must be the DM between the two users.
        if (!room.empty()) {
          if (room.rfind("dm.", 0) == 0) {
            if (room != dmRoomId(user.id, toUserId))
              return featErr(out, 403, "Not your call.");
          } else if (!isJoinedRoomLocked(user, room) ||
                     !isJoinedRoomLocked(*target, room)) {
            return featErr(out, 403, "Not a member of that channel.");
          }
        }
        std::string pairKey = user.id < toUserId
            ? user.id + "|" + toUserId : toUserId + "|" + user.id;
        long long now = nowMs();
        for (auto it = g_recentCallRings.begin();
             it != g_recentCallRings.end();)
          it = it->second < now ? g_recentCallRings.erase(it)
                                : std::next(it);
        if (room.empty() && kind != "ring" &&
            !g_recentCallRings.count(pairKey))
          return featErr(out, 403, "No recent call with that user.");
        if (kind == "ring" || kind == "accept" || kind == "join" ||
            kind == "offer")
          g_recentCallRings[pairKey] = now + 10LL * 60 * 1000;
        only.push_back(toUserId);
      }
    }
    Json payload = Json::object();
    payload.set("fromUserId", Json::string(user.id));
    payload.set("toUserId", Json::string(toUserId));
    payload.set("kind", Json::string(kind));
    payload.set("room", Json::string(room));
    payload.set("data", data ? *data : Json());
    std::string callId = data ? data->getStr("callId") : "";
    signalInboxStore(payload, only);
    if (kind == "ring" && !toUserId.empty()) {
      std::string frame = "event: call_signal\ndata: " +
          jsonStringify(payload) + "\n\n";
      pendingRingStore(user.id, toUserId, callId, frame);
    } else if (kind == "ring-ack" && !toUserId.empty()) {
      pendingRingAck(user.id, toUserId, callId);
    } else if (!toUserId.empty() &&
        (kind == "accept" || kind == "decline" || kind == "hangup" ||
         kind == "end" || kind == "leave")) {
      pendingRingClear(user.id, toUserId, callId);
    }
    int delivered = broadcast("call_signal", payload, &only);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("delivered", Json::number(delivered));
    out = jsonResponse(200, root);
    return true;
  }
  // ---- Generic extras ----
  if (route == "/api/extras" && method == "GET") {
    if (!rateAllow("extras-read:" + user.id, 600, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string kind = query.count("kind") ? query.at("kind") : "";
    std::string room = query.count("room") ? query.at("room") : "";
    std::string targetId = query.count("targetId") ? query.at("targetId") : "";
    if (!kind.empty() && extraScope(kind) == 0)
      return featErr(out, 400, "Kind is not valid.");
    if (!room.empty() && !validRoomId(room))
      return featErr(out, 400, "Room is not valid.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json items = Json::array();
    for (auto& extra : g_db.extras) {
      if (!kind.empty() && extra.kind != kind) continue;
      if (!room.empty() && extra.room != room) continue;
      if (!targetId.empty() && extra.targetId != targetId) continue;
      if (!canReadExtraLocked(user, extra)) continue;
      items.arr.push_back(extraJson(extra));
      if (items.arr.size() >= 2000) break;
    }
    Json root = Json::object();
    root.set("items", items);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/extras" && method == "POST") {
    if (!rateAllow("extras:" + user.id, 300, 60))
      return featErr(out, 429, "Slow down a bit.");
    if (!bodyFieldIs(body, "kind", Json::Str) ||
        !bodyFieldIs(body, "room", Json::Str) ||
        !bodyFieldIs(body, "targetId", Json::Str))
      return featErr(out, 400, "Item is not valid.");
    std::string kind = body.getStr("kind");
    std::string room = body.getStr("room");
    std::string targetId = body.getStr("targetId");
    if (extraScope(kind) == 0)
      return featErr(out, 400, "Kind is not valid.");
    if (!room.empty() && !validRoomId(room))
      return featErr(out, 400, "Room is not valid.");
    if (!validExtraTargetId(targetId))
      return featErr(out, 400, "Target is not valid.");
    Json data = Json::object();
    const Json* dataField = body.find("data");
    if (dataField) {
      if (dataField->type != Json::Obj)
        return featErr(out, 400, "Data must be an object.");
      data = *dataField;
    }
    stripSecretsRecursive(data);
    if (!validExtraDataObject(data))
      return featErr(out, 400, "Data is not valid or is too large.");
    std::string plainToken;
    Extra createdExtra;
    bool tokenKind = kind == "external_invite" || kind == "api_token";
    Json root = Json::object();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      int status = 403;
      std::string error;
      if (!canCreateExtraLocked(user, kind, room, status, error))
        return featErr(out, status, error);
      long long owned = 0, ownedKind = 0;
      for (auto& extra : g_db.extras) {
        if (extra.ownerId != user.id) continue;
        owned++;
        if (extra.kind == kind) ownedKind++;
      }
      if (owned >= 2000)
        return featErr(out, 400, "Too many items.");
      if (extraScope(kind) == 1 && ownedKind >= 200)
        return featErr(out, 400, "Too many items of that kind.");
      if (kind == "join_request") {
        for (auto& extra : g_db.extras) {
          if (extra.kind != "join_request" || extra.room != room ||
              extra.ownerId != user.id) continue;
          Json existing;
          extraData(extra, existing);
          std::string status = existing.getStr("status");
          if (status.empty() || status == "pending")
            return featErr(out, 409,
                           "You already asked to join that channel.");
        }
        data.set("status", Json::string("pending"));
        jsonRemoveKey(data, "approvedBy");
        jsonRemoveKey(data, "decidedBy");
      }
      if (kind == "api_token") {
        Json scopes = Json::array();
        for (auto& scope : sanitizeApiTokenScopes(data))
          scopes.arr.push_back(Json::string(scope));
        data.set("scopes", scopes);
        jsonRemoveKey(data, "scope");
        data.set("expiresAt", Json::number(static_cast<double>(
            capFutureTimeMs(data.getInt("expiresAt"),
                            90LL * 24 * 3600 * 1000,
                            365LL * 24 * 3600 * 1000))));
      }
      if (kind == "external_invite") {
        ensureOrgsLocked();
        std::string orgId = trim(data.getStr("orgId"));
        std::string roomOrg = channelOrgIdLocked(room);
        if (!orgId.empty() && !room.empty() && orgId != roomOrg)
          return featErr(out, 400, "That channel is not in that org.");
        if (orgId.empty()) orgId = roomOrg;
        if (orgId != kDefaultOrgId) {
          std::vector<Org> orgs = loadOrgsLocked();
          if (!findOrgIn(orgs, orgId))
            return featErr(out, 404, "Org not found.");
          if (user.role == "guest" ||
              !isOrgMemberLocked(orgId, user.id))
            return featErr(out, 403, "Only org members can do that.");
        }
        data.set("orgId", Json::string(orgId));
        data.set("status", Json::string("pending"));
        long long expiresAt = data.getInt("expiresAt");
        if (expiresAt <= 0 && data.getInt("expiresHours") > 0)
          expiresAt = nowMs() + data.getInt("expiresHours") * 3600000LL;
        data.set("expiresAt", Json::number(static_cast<double>(
            capFutureTimeMs(expiresAt, 7LL * 24 * 3600 * 1000,
                            30LL * 24 * 3600 * 1000))));
        long long maxUses = data.getInt("maxUses");
        if (maxUses <= 0) maxUses = 1;
        if (maxUses > 25) maxUses = 25;
        data.set("maxUses", Json::number(static_cast<double>(maxUses)));
        data.set("uses", Json::number(0));
        data.set("usedByIds", Json::array());
        jsonRemoveKey(data, "usedAt");
        jsonRemoveKey(data, "usedBy");
        jsonRemoveKey(data, "acceptedBy");
      }
      if (tokenKind) {
        plainToken = randomHex(32);
        data.set("tokenHash", Json::string(toHex(sha256(plainToken))));
      }
      Extra extra;
      extra.id = makeId("x");
      extra.kind = kind;
      extra.ownerId = user.id;
      extra.room = room;
      extra.targetId = targetId;
      extra.dataJson = jsonStringify(data);
      extra.created = extra.updated = nowMs();
      g_db.extras.push_back(extra);
      createdExtra = extra;
      saveDbLocked();
      root.set("item", extraJson(extra));
    }
    broadcastExtra("extra_created", createdExtra);
    if (kind == "external_invite")
      root.set("inviteToken", Json::string(plainToken));
    if (kind == "api_token")
      root.set("apiToken", Json::string(plainToken));
    out = jsonResponse(201, root);
    return true;
  }
  if (parts.size() == 3 && parts[0] == "api" && parts[1] == "extras" &&
      (method == "PATCH" || method == "DELETE")) {
    if (!rateAllow("extras:" + user.id, 300, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string id = parts[2];
    if (!validRoomId(id)) return featErr(out, 404, "Item not found.");
    Channel joinedChannel;
    bool joinedChannelChanged = false;
    Extra changedExtra;
    Json approvedData = Json::object();
    std::string requesterId;
    Json root = Json::object();
    {
      std::unique_lock<std::mutex> lock(g_dbMutex);
      Extra* extra = nullptr;
      for (auto& item : g_db.extras)
        if (item.id == id) extra = &item;
      if (!extra) return featErr(out, 404, "Item not found.");
      if (!canModifyExtraLocked(user, *extra, method == "DELETE"))
        return featErr(out, 403, "You cannot do that.");
      if (method == "DELETE") {
        changedExtra = *extra;
        g_db.extras.erase(std::remove_if(g_db.extras.begin(), g_db.extras.end(),
            [&](const Extra& item) { return item.id == id; }),
            g_db.extras.end());
        saveDbLocked();
        out = jsonResponse(200, okJson);
        lock.unlock();
        broadcastExtra("extra_deleted", changedExtra);
        return true;
      }
      if (!bodyFieldIs(body, "room", Json::Str) ||
          !bodyFieldIs(body, "targetId", Json::Str))
        return featErr(out, 400, "Item is not valid.");
      std::string newRoom = body.find("room") ? body.getStr("room")
                                              : extra->room;
      std::string newTarget = body.find("targetId")
          ? body.getStr("targetId") : extra->targetId;
      if (!newRoom.empty() && !validRoomId(newRoom))
        return featErr(out, 400, "Room is not valid.");
      if (!validExtraTargetId(newTarget))
        return featErr(out, 400, "Target is not valid.");
      if (extra->kind == "join_request" && newRoom != extra->room)
        return featErr(out, 403,
                       "A join request cannot be moved to another channel.");
      if (newRoom != extra->room && extraScope(extra->kind) == 2) {
        int status = 403;
        std::string error;
        if (!canCreateExtraLocked(user, extra->kind, newRoom, status, error))
          return featErr(out, status, error);
      }
      Json data;
      extraData(*extra, data);
      Json oldData = data;
      std::string savedTokenHash = data.getStr("tokenHash");
      if (body.find("data")) {
        const Json* dataField = body.find("data");
        if (dataField->type != Json::Obj)
          return featErr(out, 400, "Data must be an object.");
        Json patch = *dataField;
        stripSecretsRecursive(patch);
        if (extra->kind == "join_request" ||
            extra->kind == "api_token" ||
            extra->kind == "external_invite") {
          for (auto& kv : patch.obj) data.set(kv.first, kv.second);
        } else {
          data = patch;
        }
        if (!validExtraDataObject(data))
          return featErr(out, 400, "Data is not valid or is too large.");
        if (!savedTokenHash.empty())
          data.set("tokenHash", Json::string(savedTokenHash));
      }
      if (extra->kind == "api_token") {
        Json scopes = Json::array();
        for (auto& scope : sanitizeApiTokenScopes(data))
          scopes.arr.push_back(Json::string(scope));
        data.set("scopes", scopes);
        jsonRemoveKey(data, "scope");
        data.set("expiresAt", Json::number(static_cast<double>(
            capFutureTimeMs(data.getInt("expiresAt"),
                            90LL * 24 * 3600 * 1000,
                            365LL * 24 * 3600 * 1000))));
      }
      if (extra->kind == "external_invite") {
        data.set("uses", Json::number(
            static_cast<double>(oldData.getInt("uses"))));
        const Json* usedByIds = oldData.find("usedByIds");
        data.set("usedByIds", usedByIds ? *usedByIds : Json::array());
        if (!oldData.getStr("usedBy").empty())
          data.set("usedBy", Json::string(oldData.getStr("usedBy")));
        if (oldData.getInt("usedAt") > 0)
          data.set("usedAt", Json::number(
              static_cast<double>(oldData.getInt("usedAt"))));
        std::string oldStatus = oldData.getStr("status");
        if (data.getStr("status") != oldStatus &&
            data.getStr("status") != "revoked")
          data.set("status", Json::string(
              oldStatus.empty() ? "pending" : oldStatus));
        long long maxUses = data.getInt("maxUses");
        if (maxUses <= 0) maxUses = 1;
        if (maxUses > 25) maxUses = 25;
        data.set("maxUses", Json::number(static_cast<double>(maxUses)));
        data.set("expiresAt", Json::number(static_cast<double>(
            capFutureTimeMs(data.getInt("expiresAt"),
                            7LL * 24 * 3600 * 1000,
                            30LL * 24 * 3600 * 1000))));
      }
      bool approving = false;
      if (extra->kind == "join_request") {
        std::string current = oldData.getStr("status");
        if (current.empty()) current = "pending";
        std::string next = data.getStr("status");
        if (next.empty()) {
          next = current;
          data.set("status", Json::string(next));
        }
        if (extra->ownerId == user.id) {
          if (next != current &&
              !(current == "pending" &&
                (next == "cancelled" || next == "withdrawn")))
            return featErr(out, 403,
                "Only a mod, admin or the channel creator of that "
                "channel can decide join requests.");
        } else {
          if (!joinApproverLocked(user, extra->room))
            return featErr(out, 403, "No access to that request.");
          if (next != "pending" && next != "approved" &&
              next != "rejected" && next != "cancelled" &&
              next != "withdrawn")
            return featErr(out, 400, "That status is not valid.");
        }
        approving = next == "approved" && current == "pending";
        if (next == "approved" && extra->ownerId == user.id)
          return featErr(out, 403, "You cannot approve your own request.");
      }
      extra->room = newRoom;
      extra->targetId = newTarget;
      extra->dataJson = jsonStringify(data);
      extra->updated = nowMs();
      if (approving) {
        Channel* channel = findChannelMutLocked(extra->room);
        const User* requester = findUserLocked(extra->ownerId);
        if (channel && requester && !requester->banned) {
          materializeMembersLocked(*channel);
          if (!containsId(channel->members, extra->ownerId))
            channel->members.push_back(extra->ownerId);
          joinedChannel = *channel;
          joinedChannelChanged = true;
          requesterId = extra->ownerId;
          approvedData.set("item", extraJson(*extra));
          approvedData.set("channel",
                           channelJsonLocked(*channel, *requester));
        }
      }
      changedExtra = *extra;
      saveDbLocked();
      root.set("item", extraJson(*extra));
    }
    broadcastExtra("extra_updated", changedExtra);
    if (joinedChannelChanged) {
      broadcastChannel("channel_updated", joinedChannel, user);
      std::vector<std::string> only = {requesterId};
      broadcast("join_request_approved", approvedData, &only);
    }
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/external/accept" && method == "POST") {
    if (!rateAllow("external-accept:" + user.id, 30, 60) ||
        !rateAllow("external-accept-ip:" + clientIp(req), 60, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string token = trim(body.getStr("token"));
    if (token.empty() || token.size() > 200)
      return featErr(out, 404, "Invite not found.");
    std::string hash = toHex(sha256(token));
    Channel joinedChannel;
    Extra inviteExtra;
    std::string room;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      ensureOrgsLocked();
      Extra* invite = nullptr;
      Json inviteData;
      for (auto& extra : g_db.extras) {
        if (extra.kind != "external_invite") continue;
        Json data;
        if (!extraData(extra, data)) continue;
        std::string stored = data.getStr("tokenHash");
        if (!stored.empty() && constantTimeEqual(stored, hash)) {
          invite = &extra;
          inviteData = data;
          break;
        }
      }
      if (!invite) return featErr(out, 404, "Invite not found.");
      Channel* channel = findChannelMutLocked(invite->room);
      if (!channel) return featErr(out, 404, "Invite not found.");
      std::vector<std::string> usedByIds;
      const Json* usedField = inviteData.find("usedByIds");
      if (usedField && usedField->type == Json::Arr)
        for (auto& item : usedField->arr)
          if (item.type == Json::Str) usedByIds.push_back(item.str);
      bool alreadyUsed = containsId(usedByIds, user.id) ||
                         inviteData.getStr("usedBy") == user.id;
      long long maxUses = inviteData.getInt("maxUses");
      if (maxUses <= 0) maxUses = 1;
      if (maxUses > 25) maxUses = 25;
      long long uses = inviteData.getInt("uses");
      if (uses <= 0 && !inviteData.getStr("usedBy").empty()) uses = 1;
      long long expiresAt = inviteData.getInt("expiresAt");
      if (inviteData.getStr("status") == "revoked" ||
          (!alreadyUsed && uses >= maxUses) ||
          (!alreadyUsed && expiresAt > 0 && expiresAt <= nowMs()))
        return featErr(out, 404, "Invite not found.");
      std::string orgId = !inviteData.getStr("orgId").empty()
          ? inviteData.getStr("orgId")
          : channelOrgIdLocked(invite->room);
      if (orgId != kDefaultOrgId && user.role == "guest")
        return featErr(out, 403, "Guests cannot join orgs.");
      addOrgMemberLocked(orgId, user.id);
      materializeMembersLocked(*channel);
      if (!containsId(channel->members, user.id))
        channel->members.push_back(user.id);
      joinedChannel = *channel;
      room = invite->room;
      if (!alreadyUsed) {
        usedByIds.push_back(user.id);
        Json usedJson = Json::array();
        for (auto& id : usedByIds) usedJson.arr.push_back(Json::string(id));
        inviteData.set("usedByIds", usedJson);
        inviteData.set("uses", Json::number(
            static_cast<double>(uses + 1)));
        inviteData.set("usedBy", Json::string(user.id));
        inviteData.set("acceptedBy", Json::string(user.id));
        inviteData.set("usedAt",
            Json::number(static_cast<double>(nowMs())));
        inviteData.set("status", Json::string(
            uses + 1 >= maxUses ? "accepted" : "pending"));
      }
      invite->dataJson = jsonStringify(inviteData);
      invite->updated = nowMs();
      inviteExtra = *invite;
      saveDbLocked();
    }
    broadcastExtra("extra_updated", inviteExtra);
    broadcastChannel("channel_updated", joinedChannel, user);
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("room", Json::string(room));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/summary" && method == "GET") {
    if (!rateAllow("summary:" + user.id, 60, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string room = query.count("room") ? query.at("room") : "";
    std::string parentId = query.count("parentId") ? query.at("parentId") : "";
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!canAccessRoomLocked(user, room))
      return featErr(out, 403, "No access to that room.");
    std::vector<const Message*> msgs;
    for (auto& m : g_db.messages) {
      if (m.room != room || m.deleted || m.text.empty()) continue;
      if (!parentId.empty() && m.id != parentId && m.parentId != parentId)
        continue;
      if (authorHiddenLocked(user.id, m.authorId)) continue;
      msgs.push_back(&m);
    }
    Json root = summarizeMessagesLocked(msgs);
    root.set("room", Json::string(room));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/analytics" && method == "GET") {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
    if (!rateAllow("analytics:" + user.id, 60, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    long long now = nowMs();
    long long users = 0, messages = 0, reactions = 0, pins = 0;
    for (auto& u : g_db.users) if (!u.bot) users++;
    std::map<std::string, long long> byChannel, byUser, byDay;
    std::set<std::string> active;
    for (auto& u : g_db.users)
      if (!u.bot && u.lastSeen >= now - 7LL * 24 * 3600 * 1000)
        active.insert(u.id);
    for (auto& m : g_db.messages) {
      if (m.deleted) continue;
      if (m.room.rfind("dm.", 0) == 0) continue;
      messages++;
      if (m.pinned) pins++;
      for (auto& kv : m.reactions)
        reactions += static_cast<long long>(kv.second.size());
      byChannel[m.room]++;
      byUser[m.authorId]++;
      if (m.ts >= now - 7LL * 24 * 3600 * 1000) active.insert(m.authorId);
      if (m.ts >= now - 14LL * 24 * 3600 * 1000) {
        std::time_t secs = static_cast<std::time_t>(m.ts / 1000);
        std::tm tmv;
        gmtime_r(&secs, &tmv);
        char buf[16];
        std::strftime(buf, sizeof(buf), "%Y-%m-%d", &tmv);
        byDay[buf]++;
      }
    }
    Json totals = Json::object();
    totals.set("users", Json::number(static_cast<double>(users)));
    totals.set("channels",
               Json::number(static_cast<double>(g_db.channels.size())));
    totals.set("messages", Json::number(static_cast<double>(messages)));
    totals.set("files", Json::number(static_cast<double>(g_db.files.size())));
    totals.set("reactions", Json::number(static_cast<double>(reactions)));
    totals.set("pins", Json::number(static_cast<double>(pins)));
    Json byDayJson = Json::array();
    for (int i = 13; i >= 0; i--) {
      std::time_t secs =
          static_cast<std::time_t>((now - i * 24LL * 3600 * 1000) / 1000);
      std::tm tmv;
      gmtime_r(&secs, &tmv);
      char buf[16];
      std::strftime(buf, sizeof(buf), "%Y-%m-%d", &tmv);
      Json entry = Json::object();
      entry.set("day", Json::string(buf));
      entry.set("count", Json::number(static_cast<double>(byDay[buf])));
      byDayJson.arr.push_back(entry);
    }
    auto topList = [](const std::map<std::string, long long>& counts,
                      size_t limit) {
      std::vector<std::pair<std::string, long long>> sorted(counts.begin(),
                                                            counts.end());
      std::sort(sorted.begin(), sorted.end(),
                [](const std::pair<std::string, long long>& a,
                   const std::pair<std::string, long long>& b) {
                  return a.second > b.second;
                });
      if (sorted.size() > limit) sorted.resize(limit);
      return sorted;
    };
    Json topChannels = Json::array();
    for (auto& entry : topList(byChannel, 5)) {
      const Channel* channel = findChannelLocked(entry.first);
      Json j = Json::object();
      j.set("room", Json::string(entry.first));
      j.set("name", Json::string(channel ? channel->name : entry.first));
      j.set("count", Json::number(static_cast<double>(entry.second)));
      topChannels.arr.push_back(j);
    }
    Json topUsers = Json::array();
    for (auto& entry : topList(byUser, 5)) {
      const User* author = findUserLocked(entry.first);
      Json j = Json::object();
      j.set("userId", Json::string(entry.first));
      j.set("name", Json::string(author ? (author->displayName.empty()
                                               ? author->username
                                               : author->displayName)
                                        : "unknown"));
      j.set("count", Json::number(static_cast<double>(entry.second)));
      topUsers.arr.push_back(j);
    }
    std::map<std::string, long long> searchCounts;
    for (auto& extra : g_db.extras) {
      if (extra.kind != "search_history") continue;
      // Only the viewer's own search terms, never other users'.
      if (extra.ownerId != user.id) continue;
      Json data;
      if (!extraData(extra, data)) continue;
      std::string q = trim(data.getStr("q", data.getStr(
          "query", data.getStr("text", data.getStr("search")))));
      if (!q.empty()) searchCounts[toLower(q)]++;
    }
    Json searches = Json::array();
    for (auto& entry : topList(searchCounts, 20)) {
      Json j = Json::object();
      j.set("q", Json::string(entry.first));
      j.set("count", Json::number(static_cast<double>(entry.second)));
      searches.arr.push_back(j);
    }
    Json root = Json::object();
    root.set("totals", totals);
    root.set("byDay", byDayJson);
    root.set("topChannels", topChannels);
    root.set("topUsers", topUsers);
    root.set("searches", searches);
    long long activeCount = 0;
    for (auto& id : active) {
      const User* u = findUserLocked(id);
      if (u && !u->bot) activeCount++;
    }
    root.set("activeUsers7d", Json::number(static_cast<double>(activeCount)));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/workflows/run" && method == "POST") {
    if (!rateAllow("workflow-run:" + user.id, 60, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string id = body.getStr("id", body.getStr("workflowId"));
    std::vector<GeneratedMsg> generated;
    int ran = 0;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      Extra* found = nullptr;
      for (auto& extra : g_db.extras)
        if (extra.id == id && extra.kind == "workflow") found = &extra;
      if (!found) return featErr(out, 404, "Workflow not found.");
      if (found->ownerId != user.id && !isModOrAbove(user))
        return featErr(out, 403, "Only the workflow creator or a mod can run it.");
      const User* fresh = findUserLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      Extra workflow = *found;
      std::string error;
      if (!runWorkflowStepsLocked(workflow, *fresh, generated, ran, error))
        return featErr(out, 400, error);
      g_workflowLastRunAt[workflow.id] = nowMs();
      saveDbLocked();
    }
    for (auto& msg : generated) {
      Json data = Json::object();
      data.set("message", msg.decorated);
      broadcastToRoom("message", data, msg.room);
    }
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("ran", Json::number(ran));
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/huddles" && method == "GET") {
    std::string room = query.count("room") ? query.at("room") : "";
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!canAccessRoomLocked(user, room))
        return featErr(out, 403, "No access to that room.");
    }
    Json root = Json::object();
    root.set("room", Json::string(room));
    root.set("participants", huddleParticipantsJson(huddleSnapshot(room)));
    out = jsonResponse(200, root);
    return true;
  }
  if ((route == "/api/huddles/join" || route == "/api/huddles/leave" ||
       route == "/api/huddles/state") && method == "POST") {
    if (!rateAllow("huddle:" + user.id, 300, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string room = body.getStr("room");
    if (!validRoomId(room))
      return featErr(out, 400, "Room is not valid.");
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (route == "/api/huddles/join") {
        const Channel* channel = findChannelLocked(room);
        if (channel && channel->archived)
          return featErr(out, 403, "Channel is archived.");
        if (!isJoinedRoomLocked(user, room))
          return featErr(out, 403, "Join the channel to join its huddle.");
      } else if (!canAccessRoomLocked(user, room)) {
        return featErr(out, 403, "No access to that room.");
      }
    }
    std::vector<HuddleParticipant> participants;
    {
      std::lock_guard<std::mutex> lock(g_huddleMutex);
      auto& list = g_huddles[room];
      auto mine = std::find_if(list.begin(), list.end(),
          [&](const HuddleParticipant& p) { return p.userId == user.id; });
      if (route == "/api/huddles/join") {
        if (mine == list.end()) {
          if (list.size() >= 50)
            return featErr(out, 400, "That huddle is full.");
          HuddleParticipant participant;
          participant.userId = user.id;
          participant.muted = body.getBool("muted");
          participant.sharing = body.getBool("sharing");
          participant.joinedAt = nowMs();
          list.push_back(participant);
        }
      } else if (route == "/api/huddles/leave") {
        list.erase(std::remove_if(list.begin(), list.end(),
            [&](const HuddleParticipant& p) { return p.userId == user.id; }),
            list.end());
      } else {
        if (mine == list.end())
          return featErr(out, 404, "You are not in that huddle.");
        if (body.find("muted")) mine->muted = body.getBool("muted");
        if (body.find("sharing")) mine->sharing = body.getBool("sharing");
      }
      participants = list;
      if (list.empty()) g_huddles.erase(room);
    }
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("room", Json::string(room));
    root.set("participants", huddleParticipantsJson(participants));
    broadcastToRoom("huddle_update", root, room);
    out = jsonResponse(200, root);
    return true;
  }
  return false;
}


// ---- SQL viewer (admin only, read only) ----
// Lists databases and tables and shows the first 50 rows of a table
// as stored, so encrypted fields stay encrypted on screen, except
// credential columns (password hashes, salts, session/API/webhook
// token hashes, TOTP and SSO secrets, keys and the like), whose
// values are replaced server-side with [hidden] so an admin session
// or a curl with an admin cookie cannot read them out. Column names,
// types and row counts stay visible. There is no SQL input: database
// and table names must match the live list before they are quoted
// into a fixed SELECT, and every other value is bound. Works on
// MySQL and SQLite. Caller does not hold g_dbMutex; this takes it so
// a save cannot rewrite a table halfway through a read. Keep this
// rule in step with server.js.
static std::string sqlViewQuote(const std::string& name) {
  std::string out;
  char q = g_useMysql ? '`' : '"';
  out += q;
  for (char c : name) {
    if (c == q) out += q;
    out += c;
  }
  out += q;
  return out;
}
// Token-based so harmless columns stay visible: keyword, keyboard,
// iterations, username_enc, text_enc, totp_enabled and the channel
// is_private/private flag are not credentials. A bare key/k column is
// the name column of a key/value table, not a key itself; api_key,
// private_key, key_hash and friends are hidden.
static bool sqlViewSensitiveColumn(const std::string& name) {
  std::vector<std::string> tokens;
  std::string token;
  for (size_t i = 0; i < name.size(); i++) {
    char c = name[i];
    bool upper = c >= 'A' && c <= 'Z';
    bool alnum = upper || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9');
    if (alnum && upper && !token.empty() &&
        ((name[i - 1] >= 'a' && name[i - 1] <= 'z') ||
         (name[i - 1] >= '0' && name[i - 1] <= '9'))) {
      tokens.push_back(token);
      token.clear();
    }
    if (alnum) {
      token += upper ? static_cast<char>(c - 'A' + 'a') : c;
    } else if (!token.empty()) {
      tokens.push_back(token);
      token.clear();
    }
  }
  if (!token.empty()) tokens.push_back(token);
  std::string joined;
  for (auto& t : tokens) joined += t;
  // HMAC blind index of the username.
  if (joined == "usernameindex" || joined == "usernameidx")
    return true;
  static const char* compounds[] = {"password", "passwd", "passhash",
      "apikey", "privatekey", "signingkey", "secretkey",
      "clientsecret", "tokenhash", "secrethash"};
  for (const char* c : compounds)
    if (joined.find(c) != std::string::npos) return true;
  static const char* bad[] = {"pass", "pwd", "salt", "hash", "secret",
      "secrets", "token", "tokens", "csrf", "credential",
      "credentials", "authentication"};
  auto has = [&](const char* want) {
    for (auto& t : tokens) if (t == want) return true;
    return false;
  };
  for (const char* b : bad) if (has(b)) return true;
  if (has("key") && joined != "key") return true;
  if (has("private") &&
      !(tokens.size() == 1 ||
        (tokens.size() == 2 && tokens[0] == "is"))) return true;
  if (has("totp")) {
    bool flagOnly = true;
    for (auto& t : tokens)
      if (t != "totp" && t != "enabled" && t != "required" &&
          t != "verified") flagOnly = false;
    if (!flagOnly) return true;
  }
  return false;
}
// Generic key/value rows (meta, kv, extras_kv): the value column has
// a harmless name, so decide from the key in the same row. This
// covers meta wrapped_data_key/verifier and secret-bearing extras
// keys (SSO config, OAuth clients/codes, SCIM token, signing key,
// passkeys) whose values are encrypted JSON but still not shown.
static bool sqlViewSensitiveKey(const std::string& keyText) {
  std::string key;
  for (char c : keyText)
    key += (c >= 'A' && c <= 'Z')
        ? static_cast<char>(c - 'A' + 'a') : c;
  if (key == "schema" || key == "schema_version" ||
      key == "key_version") return false;
  static const char* prefixes[] = {"wrapped_data_key", "verifier",
      "key_check", "oauthsigningkey", "oauthclient", "oauthaccess",
      "oauthrefresh", "oauthcode", "oidc:config", "scim:token",
      "passkeys", "passkey_challenges"};
  for (const char* p : prefixes) {
    std::string prefix(p);
    if (key == prefix ||
        key.rfind(prefix + ":", 0) == 0 ||
        key.rfind(prefix + "_", 0) == 0) return true;
  }
  return sqlViewSensitiveColumn(key);
}
static std::string sqlViewCellText(const std::string& raw) {
  std::string text = raw;
  if (text.size() > 300)
    text = text.substr(0, 300) + "... (" +
           std::to_string(raw.size()) + " chars)";
  // Keep the JSON valid whatever is stored: drop control bytes and
  // broken UTF-8 sequences.
  std::string clean;
  for (size_t i = 0; i < text.size();) {
    unsigned char c = static_cast<unsigned char>(text[i]);
    if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') { i++; continue; }
    if (c < 0x80) { clean += text[i]; i++; continue; }
    size_t extra = (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2
                   : (c & 0xF8) == 0xF0 ? 3 : 0;
    bool ok = extra > 0 && i + extra < text.size();
    for (size_t j = 1; ok && j <= extra; j++)
      ok = (static_cast<unsigned char>(text[i + j]) & 0xC0) == 0x80;
    if (!ok) { clean += '?'; i++; continue; }
    clean.append(text, i, extra + 1);
    i += extra + 1;
  }
  return clean;
}
static std::string sqlViewCurrentDb() {
  if (g_useMysql) {
    size_t slash = g_mysqlDesc.rfind('/');
    return slash == std::string::npos ? g_mysqlDesc
                                      : g_mysqlDesc.substr(slash + 1);
  }
  size_t slash = g_dbPath.rfind('/');
  return slash == std::string::npos ? g_dbPath
                                    : g_dbPath.substr(slash + 1);
}
static std::vector<std::string> sqlViewDatabases() {
  // Only the configured Hacko database, never other schemas on the
  // same MySQL server.
  return {sqlViewCurrentDb()};
}
static std::vector<std::string> sqlViewTableNames(
    const std::string& dbName) {
  std::vector<std::string> out;
  if (g_useMysql) {
    Stmt st("SELECT TABLE_NAME FROM information_schema.TABLES "
            "WHERE TABLE_SCHEMA = ?1 AND TABLE_TYPE = ?2 "
            "ORDER BY TABLE_NAME");
    st.bind(1, dbName);
    st.bind(2, "BASE TABLE");
    while (st.stepRow()) out.push_back(st.text(0));
  } else {
    Stmt st("SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name");
    while (st.stepRow()) out.push_back(st.text(0));
  }
  return out;
}
static long long sqlViewCount(const std::string& dbName,
                              const std::string& table) {
  std::string from = g_useMysql
      ? sqlViewQuote(dbName) + "." + sqlViewQuote(table)
      : sqlViewQuote(table);
  Stmt st(("SELECT COUNT(*) FROM " + from).c_str());
  if (!st.stepRow()) return -1;
  return st.integer(0);
}
static bool handleSqlViewer(const User& user,
                            const std::string& route,
                            const std::string& method,
                            const std::map<std::string, std::string>& query,
                            Response& out) {
  if (route != "/api/admin/sql" && route != "/api/admin/sql/table")
    return false;
  if (method != "GET") {
    out = errorResponse(405, "Read only.");
    out.cacheOverride = "no-store";
    return true;
  }
  if (!isOwner(user)) {
    out = errorResponse(403, "Only the owner can do that.");
    out.cacheOverride = "no-store";
    return true;
  }
  std::lock_guard<std::mutex> lock(g_dbMutex);
  std::vector<std::string> databases = sqlViewDatabases();
  auto wanted = query.find("db");
  std::string dbName = wanted == query.end() || wanted->second.empty()
      ? sqlViewCurrentDb() : wanted->second;
  bool knownDb = false;
  for (auto& name : databases) if (name == dbName) knownDb = true;
  if (!knownDb || dbName != sqlViewCurrentDb()) {
    out = errorResponse(404, "No such database.");
    out.cacheOverride = "no-store";
    return true;
  }
  if (route == "/api/admin/sql") {
    auditDetail("sql_view", "user=" + user.username + " db=" + dbName);
    Json root = Json::object();
    root.set("engine", Json::string(g_useMysql ? "MySQL" : "SQLite"));
    root.set("database", Json::string(dbName));
    Json dbs = Json::array();
    for (auto& name : databases) dbs.arr.push_back(Json::string(name));
    root.set("databases", dbs);
    Json tables = Json::array();
    for (auto& name : sqlViewTableNames(dbName)) {
      Json t = Json::object();
      t.set("name", Json::string(name));
      long long rows = sqlViewCount(dbName, name);
      t.set("rows", rows < 0 ? Json() : Json::number(
          static_cast<double>(rows)));
      tables.arr.push_back(t);
    }
    root.set("tables", tables);
    out = jsonResponse(200, root);
    out.cacheOverride = "no-store";
    out.headers.push_back({"Pragma", "no-cache"});
    return true;
  }
  auto wantedTable = query.find("name");
  std::string table = wantedTable == query.end() ? "" : wantedTable->second;
  bool knownTable = false;
  for (auto& name : sqlViewTableNames(dbName))
    if (name == table) knownTable = true;
  if (!knownTable) {
    out = errorResponse(404, "No such table.");
    out.cacheOverride = "no-store";
    return true;
  }
  auditDetail("sql_view_table", "user=" + user.username + " db=" + dbName +
                                    " table=" + table);
  Json columns = Json::array();
  std::vector<std::string> columnNames;
  if (g_useMysql) {
    Stmt st("SELECT COLUMN_NAME, COLUMN_TYPE FROM "
            "information_schema.COLUMNS WHERE TABLE_SCHEMA = ?1 "
            "AND TABLE_NAME = ?2 ORDER BY ORDINAL_POSITION");
    st.bind(1, dbName);
    st.bind(2, table);
    while (st.stepRow()) {
      Json c = Json::object();
      c.set("name", Json::string(st.text(0)));
      c.set("type", Json::string(st.text(1)));
      columnNames.push_back(st.text(0));
      columns.arr.push_back(c);
    }
  } else {
    Stmt st(("PRAGMA table_info(" + sqlViewQuote(table) + ")").c_str());
    while (st.stepRow()) {
      Json c = Json::object();
      c.set("name", Json::string(st.text(1)));
      c.set("type", Json::string(st.text(2)));
      columnNames.push_back(st.text(1));
      columns.arr.push_back(c);
    }
  }
  std::string from = g_useMysql
      ? sqlViewQuote(dbName) + "." + sqlViewQuote(table)
      : sqlViewQuote(table);
  Json rows = Json::array();
  {
    // Newest first so fresh rows are on the first page instead of
    // being hidden past the limit in insertion order.
    std::string orderBy;
    for (const char* wanted : {"ts", "created", "updated", "id"}) {
      for (auto& col : columnNames)
        if (col == wanted) orderBy = wanted;
      if (!orderBy.empty()) break;
    }
    std::string selectSql = "SELECT * FROM " + from;
    if (!orderBy.empty())
      selectSql += " ORDER BY " + sqlViewQuote(orderBy) + " DESC";
    selectSql += " LIMIT 50";
    Stmt st(selectSql.c_str());
    auto lowerName = [](const std::string& s) {
      std::string out;
      for (char c : s)
        out += (c >= 'A' && c <= 'Z')
            ? static_cast<char>(c - 'A' + 'a') : c;
      return out;
    };
    long long keyIdx = -1, valIdx = -1;
    for (size_t col = 0; col < columnNames.size(); col++) {
      std::string n = lowerName(columnNames[col]);
      if (n == "key" || n == "k") keyIdx = static_cast<long long>(col);
      if (n == "value" || n == "v" || n == "v_enc")
        valIdx = static_cast<long long>(col);
    }
    while (st.stepRow()) {
      std::vector<std::string> raw(columnNames.size());
      std::vector<bool> nulls(columnNames.size(), false);
      for (size_t col = 0; col < columnNames.size(); col++) {
        if (g_useMysql) {
          nulls[col] = st.rowAt_ == 0 || st.rowAt_ > st.rows_.size() ||
                   col >= st.rows_[st.rowAt_ - 1].size() ||
                   st.rows_[st.rowAt_ - 1][col].isNull;
        } else {
          nulls[col] = !st.s ||
                   sqlite3_column_type(st.s, static_cast<int>(col)) == 5;
        }
        if (!nulls[col]) raw[col] = st.text(static_cast<int>(col));
      }
      bool hideValue = keyIdx >= 0 && valIdx >= 0 &&
          !nulls[static_cast<size_t>(keyIdx)] &&
          sqlViewSensitiveKey(raw[static_cast<size_t>(keyIdx)]);
      Json row = Json::array();
      for (size_t col = 0; col < columnNames.size(); col++) {
        if (nulls[col]) {
          row.arr.push_back(Json());
        } else if (sqlViewSensitiveColumn(columnNames[col]) ||
                   (hideValue &&
                    static_cast<long long>(col) == valIdx) ||
                   // An invite code is a bearer credential; other
                   // code columns stay visible.
                   (lowerName(table) == "invites" &&
                    lowerName(columnNames[col]) == "code")) {
          row.arr.push_back(Json::string("[hidden]"));
        } else {
          row.arr.push_back(
              Json::string(sqlViewCellText(raw[col])));
        }
      }
      rows.arr.push_back(row);
    }
  }
  Json root = Json::object();
  root.set("database", Json::string(dbName));
  root.set("table", Json::string(table));
  root.set("columns", columns);
  root.set("rows", rows);
  long long total = sqlViewCount(dbName, table);
  root.set("total", Json::number(static_cast<double>(total < 0 ? 0 : total)));
  out = jsonResponse(200, root);
  out.cacheOverride = "no-store";
  out.headers.push_back({"Pragma", "no-cache"});
  return true;
}

static Response handleApi(const Request& req) {
  const std::string& route = req.path;
  const std::string& method = req.method;
  bool stateChanging = method != "GET" && method != "HEAD";
  std::vector<std::string> parts = pathParts(route);

  if (route == "/api/health" && method == "GET") {
    // Public like Node: ok, uptime and Swarm Shield state.
    // No counts, nothing about users.
    Json root = Json::object();
    root.set("ok", Json::boolean(true));
    root.set("uptimeSec", Json::number(
        static_cast<double>(std::max(0LL, nowSec() - g_startedAtSec))));
    Json shield = Json::object();
    shield.set("on", Json::boolean(true));
    shield.set("level", Json::string(shieldLevel()));
    shield.set("goService", Json::number(
        g_swarmReady ? swarmPortNum() : 0));
    {
      std::lock_guard<std::mutex> lock(g_swarmMutex);
      shield.set("blocked", Json::number(
          static_cast<double>(g_swarmBlocked.size())));
    }
    shield.set("reports", Json::number(
        static_cast<double>(g_swarmReports.load())));
    root.set("swarmShield", shield);
    return jsonResponse(200, root);
  }
  if (route.rfind("/api/auth/oidc/", 0) == 0 ||
      route == "/api/auth/sso/config") {
    return handleOidcPublic(req);
  }
  if (route == "/api/signup" || route == "/api/login") {
    if (method != "POST") return errorResponse(405, "Method not allowed.");
    if (!checkOrigin(req) || !checkCsrf(req, nullptr)) {
      audit("csrf_rejected", req.ip, "");
      return errorResponse(403, "Invalid security token. Reload Hacko and try again.");
    }
    return route == "/api/signup" ? handleSignup(req) : handleLogin(req);
  }
  {
    Response publicRes;
    if (handleAuthPublic(req, publicRes)) return publicRes;
  }
  // Webhook posts use their own token, no session.
  if (parts.size() == 3 && parts[0] == "api" && parts[1] == "webhooks" &&
      method == "POST") {
    return handleWebhookPost(req, parts[2]);
  }

  AuthContext auth;
  bool bearerAuthed = false;
  if (method == "GET" && (route == "/api/me" || route == "/api/extras")) {
    std::string authz = req.header("authorization");
    if (authz.rfind("Bearer ", 0) == 0) {
      if (!rateAllow("bearer-ip:" + clientIp(req), 120, 60))
        return errorResponse(429, "Slow down a bit.");
      std::string token = trim(authz.substr(7));
      if (!token.empty() && token.size() <= 200) {
        std::string hash = toHex(sha256(token));
        std::lock_guard<std::mutex> lock(g_dbMutex);
        for (auto& extra : g_db.extras) {
          if (extra.kind != "api_token") continue;
          Json data;
          if (!extraData(extra, data)) continue;
          std::string stored = data.getStr("tokenHash");
          if (stored.empty() || !constantTimeEqual(stored, hash)) continue;
          if (data.getInt("expiresAt") > 0 &&
              data.getInt("expiresAt") <= nowMs())
            break;
          bool scopeOk = containsId(sanitizeApiTokenScopes(data),
                                    "read");
          if (!scopeOk) break;
          const User* owner = findUserLocked(extra.ownerId);
          if (owner && !owner->bot && !owner->banned &&
              owner->role != "guest") {
            auth.user = *owner;
            auth.ok = true;
            bearerAuthed = true;
          }
          break;
        }
      }
    }
  }
  if (!bearerAuthed) auth = authenticate(req);
  if (!auth.ok) return errorResponse(401, "Not logged in.");
  if (stateChanging && (!checkOrigin(req) || !checkCsrf(req, &auth))) {
    audit("csrf_rejected", req.ip, auth.user.username);
    return errorResponse(403, "Invalid security token. Reload Hacko and try again.");
  }
  const User& user = auth.user;
  auto query = parseQuery(req.query);
  Json okJson = Json::object();
  okJson.set("ok", Json::boolean(true));


  if (route == "/api/admin/shield" && method == "GET") {
    if (!isAdminOrAbove(user))
      return errorResponse(403, "Admins only.");
    Json root = Json::object();
    root.set("shield", shieldStatusJson());
    return jsonResponse(200, root);
  }
  if (route.rfind("/api/admin/loadtest", 0) == 0) {
    if (!isAdminOrAbove(user))
      return errorResponse(403, "Admins only.");
    if (route == "/api/admin/loadtest" && method == "GET")
      return jsonResponse(200, loadtestStatusJson());
    Json body;
    if (method == "POST" && !parseJsonBody(req, body))
      return errorResponse(400, "Invalid request.");
    if (route == "/api/admin/loadtest/start" && method == "POST") {
      long long users = body.getInt("users", 100);
      long long duration = body.getInt("duration", 60);
      long long voice = body.find("voice") ? body.getInt("voice") : 24;
      long long ramp = body.getInt("ramp", 50);
      double msgRate = 2;
      if (const Json* v = body.find("msgRate"))
        if (v->type == Json::Num) msgRate = v->num;
      if (users < 1 || users > 30000)
        return errorResponse(400, "Users must be 1 to 30000.");
      if (duration < 5 || duration > 3600)
        return errorResponse(400, "Duration must be 5 to 3600 seconds.");
      if (voice < 0 || voice > 2000)
        return errorResponse(400, "Voice users must be 0 to 2000.");
      if (ramp < 1 || ramp > 5000)
        return errorResponse(400, "Ramp must be 1 to 5000 per second.");
      if (!(msgRate > 0 && msgRate <= 60))
        return errorResponse(400, "Message rate must be up to 60.");
      if (users > 1000 && !body.getBool("confirm"))
        return errorResponse(400, "Confirm the big run first.");
      LoadtestParams prm;
      prm.users = users; prm.duration = duration;
      prm.voice = voice; prm.ramp = ramp; prm.msgRate = msgRate;
      std::string startError =
          loadtestStart(user.username, req.ip, prm);
      if (!startError.empty())
        return errorResponse(
            startError.find("already") != std::string::npos
                ? 409 : 400, startError);
      return jsonResponse(200, loadtestStatusJson());
    }
    if (route == "/api/admin/loadtest/stop" && method == "POST") {
      pid_t pid = 0;
      pid_t buildPid = 0;
      {
        std::lock_guard<std::mutex> lock(g_loadtestMutex);
        pid = g_loadtestPid;
        if (g_loadtestBuilding) {
          g_loadtestBuildCancelled = true;
          buildPid = g_loadtestBuildPid;
        }
      }
      if (buildPid > 0) {
        kill(buildPid, SIGTERM);
        audit("loadtest_build_stop", req.ip, user.username);
        return jsonResponse(200, okJson);
      }
      if (pid <= 0)
        return errorResponse(409, "No load test is running.");
      { std::ofstream out(".loadtest-stop"); out << "stop\n"; }
      {
        std::lock_guard<std::mutex> lock(g_loadtestMutex);
        g_loadtestStopping = true;
      }
      kill(pid, SIGTERM);
      std::thread([pid]() {
        std::this_thread::sleep_for(std::chrono::seconds(5));
        int status = 0;
        if (waitpid(pid, &status, WNOHANG) == 0) kill(pid, SIGKILL);
      }).detach();
      audit("loadtest_stopped", req.ip, user.username);
      return jsonResponse(200, okJson);
    }
    if (route == "/api/admin/loadtest/cleanup" && method == "POST") {
      std::string runId = trim(body.getStr("runId"));
      for (char c : runId) {
        bool ok = (c >= 'a' && c <= 'f') || (c >= '0' && c <= '9');
        if (!ok || runId.size() > 16)
          return errorResponse(400, "Run id is not valid.");
      }
      {
        std::lock_guard<std::mutex> lock(g_loadtestMutex);
        if ((g_loadtestPid > 0 || g_loadtestBuilding) &&
            (runId.empty() || runId == g_loadtestRunId)) {
          if (g_loadtestBuilding)
            return errorResponse(409,
              "Stop the load test before cleaning up.");
          int status = 0;
          if (waitpid(g_loadtestPid, &status, WNOHANG) == 0)
            return errorResponse(409,
              "Stop the load test before cleaning up.");
          g_loadtestPid = 0;
          g_loadtestTokenHash.clear();
        }
      }
      std::string prefix = runId.empty()
          ? "loadtest_" : "loadtest_" + runId + "_";
      long long goneUsers = 0, goneMessages = 0;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        std::set<std::string> ids;
        for (const User& u : g_db.users)
          if (!u.bot && u.username.rfind(prefix, 0) == 0)
            ids.insert(u.id);
        goneUsers = static_cast<long long>(ids.size());
        if (!ids.empty()) {
          size_t before = g_db.messages.size();
          g_db.messages.erase(std::remove_if(g_db.messages.begin(),
              g_db.messages.end(),
              [&](const Message& m) { return ids.count(m.authorId); }),
              g_db.messages.end());
          goneMessages = static_cast<long long>(
              before - g_db.messages.size());
          g_db.users.erase(std::remove_if(g_db.users.begin(),
              g_db.users.end(),
              [&](const User& u) { return ids.count(u.id); }),
              g_db.users.end());
          for (auto it = g_db.sessions.begin();
               it != g_db.sessions.end();) {
            if (ids.count(it->second.userId))
              it = g_db.sessions.erase(it);
            else ++it;
          }
          for (const std::string& id : ids) g_db.reads.erase(id);
          for (Channel& channel : g_db.channels)
            channel.members.erase(std::remove_if(
                channel.members.begin(), channel.members.end(),
                [&](const std::string& id) { return ids.count(id); }),
                channel.members.end());
          g_db.extras.erase(std::remove_if(g_db.extras.begin(),
              g_db.extras.end(),
              [&](const Extra& e) { return ids.count(e.ownerId); }),
              g_db.extras.end());
          saveDbLocked();
        }
      }
      audit("loadtest_cleanup", req.ip, user.username);
      Json root = Json::object();
      root.set("ok", Json::boolean(true));
      root.set("users", Json::number(goneUsers));
      root.set("messages", Json::number(goneMessages));
      return jsonResponse(200, root);
    }
    return errorResponse(404, "Not found.");
  }
  {
    Response sqlRes;
    if (handleSqlViewer(user, route, method, query, sqlRes))
      return sqlRes;
  }
  {
    Response featureRes;
    if (handleFeatures(req, auth, route, method, parts, query, featureRes))
      return featureRes;
  }

  if (route == "/api/logout" && method == "POST") {
    Json logoutBody;
    parseJsonBody(req, logoutBody);
    bool keepRemembered = logoutBody.getBool("keepRemembered");
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      User* fresh = findUserMutLocked(user.id);
      if (fresh) fresh->lastSeen = nowMs();
      // keepRemembered only clears the active cookies, so the
      // remembered account can be switched back to. A plain logout
      // revokes the session and forgets the account here.
      if (!keepRemembered) g_db.sessions.erase(auth.sessionHash);
      saveDbLocked();
    }
    audit("logout", req.ip, user.username);
    Response res = jsonResponse(200, okJson);
    res.headers = {{"Set-Cookie", "hacko_session=" + cookieFlags(true, 0)},
                   {"Set-Cookie", "hacko_csrf=" + cookieFlags(false, 0)}};
    if (!keepRemembered)
      for (auto& header : clearAccountCookies(user.id))
        res.headers.push_back(header);
    return res;
  }
  if (route == "/api/me" && method == "GET") {
    Response res;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      touchLastSeenLocked(user.id, false);
      const User* fresh = findUserLocked(user.id);
      if (!fresh) return errorResponse(401, "Not logged in.");
      res = jsonResponse(200, stateForLocked(*fresh));
      std::string csrfCookie = req.cookie("hacko_csrf");
      bool csrfOk = isHexToken(csrfCookie) &&
          constantTimeEqual(toHex(sha256(csrfCookie)), auth.session.csrfHash);
      if (!csrfOk) {
        std::string csrf = randomHex(32);
        auto it = g_db.sessions.find(auth.sessionHash);
        if (it != g_db.sessions.end()) {
          it->second.csrfHash = toHex(sha256(csrf));
          saveDbLocked();
          res.headers.push_back(
              {"Set-Cookie", "hacko_csrf=" + csrf + cookieFlags(false, SESSION_SECONDS)});
        }
      }
    }
    return res;
  }
  if (route == "/api/events" && method == "GET") {
    Response res;
    res.isSse = true;
    res.sseUserId = user.id;
    return res;
  }
  if (route == "/api/profile" && method == "PATCH") {
    if (!rateAllow("profile:" + user.id, 60, 3600))
      return errorResponse(429, "Slow down a bit.");
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    if (!bodyFieldIs(body, "displayName", Json::Str) ||
        !bodyFieldIs(body, "status", Json::Str) ||
        !bodyFieldIs(body, "bio", Json::Str) ||
        !bodyFieldIs(body, "timezone", Json::Str) ||
        !bodyFieldIs(body, "dnd", Json::Bool) ||
        !bodyFieldIs(body, "statusEmoji", Json::Str) ||
        !bodyFieldIs(body, "email", Json::Str) ||
        !bodyFieldIs(body, "pronouns", Json::Str) ||
        !bodyFieldIs(body, "presence", Json::Str) ||
        !bodyFieldIs(body, "avatarColor", Json::Str) ||
        !bodyFieldIs(body, "theme", Json::Str))
      return errorResponse(400, "Profile is not valid.");
    if (body.find("theme") && !validTheme(body.getStr("theme")))
      return errorResponse(400, "Theme is not valid.");
    Json eventData = Json::object();
    Json selfEventData = Json::object();
    Response res;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      User* fresh = findUserMutLocked(user.id);
      if (!fresh) return errorResponse(401, "Not logged in.");
      User updated = *fresh;
      if (body.find("displayName")) updated.displayName = trim(body.getStr("displayName"));
      if (body.find("status")) updated.status = trim(body.getStr("status"));
      if (body.find("bio")) updated.bio = trim(body.getStr("bio"));
      if (body.find("timezone")) updated.timezone = trim(body.getStr("timezone"));
      if (body.find("dnd")) updated.dnd = body.getBool("dnd");
      if (body.find("statusEmoji")) updated.statusEmoji = trim(body.getStr("statusEmoji"));
      if (body.find("avatarColor"))
        updated.avatarColor = toLower(trim(body.getStr("avatarColor")));
      if (body.find("email")) updated.email = trim(body.getStr("email"));
      if (body.find("pronouns")) updated.pronouns = trim(body.getStr("pronouns"));
      if (body.find("presence")) updated.presence = trim(body.getStr("presence"));
      if (body.find("links")) {
        updated.links.clear();
        const Json* links = body.find("links");
        if (links->type == Json::Arr) {
          if (links->arr.size() > 5)
            return errorResponse(400, "Links are not valid.");
          for (auto& item : links->arr) {
            if (item.type != Json::Str)
              return errorResponse(400, "Links are not valid.");
            std::string link = trim(item.str);
            if (!link.empty()) updated.links.push_back(link);
          }
        } else if (links->type == Json::Str) {
          std::string link = trim(links->str);
          if (!link.empty()) updated.links.push_back(link);
        } else {
          return errorResponse(400, "Links are not valid.");
        }
      }
      if (!validDisplayName(updated.displayName))
        return errorResponse(400, "Display name is not valid.");
      if (updated.status.size() > 60 || hasControl(updated.status, false) ||
          !validUtf8(updated.status))
        return errorResponse(400, "Status is not valid.");
      if (updated.bio.size() > 160 || hasControl(updated.bio, true) ||
          !validUtf8(updated.bio))
        return errorResponse(400, "Bio is not valid.");
      if (!validTimezone(updated.timezone))
        return errorResponse(400, "Timezone is not valid.");
      if (!validStatusEmoji(updated.statusEmoji))
        return errorResponse(400, "Status emoji is not valid.");
      if (!validAvatarColor(updated.avatarColor))
        return errorResponse(400, "Avatar colour is not valid.");
      if (!validEmail(updated.email))
        return errorResponse(400, "Email is not valid.");
      if (updated.pronouns.size() > 40 || hasControl(updated.pronouns, false) ||
          !validUtf8(updated.pronouns))
        return errorResponse(400, "Pronouns are not valid.");
      if (updated.presence != "online" && updated.presence != "away" &&
          updated.presence != "busy")
        return errorResponse(400, "Presence is not valid.");
      for (auto& link : updated.links)
        if (link.size() > 200 || hasControl(link, false) || !validUtf8(link) ||
            link.find(' ') != std::string::npos)
          return errorResponse(400, "Links are not valid.");
      *fresh = updated;
      if (body.find("theme"))
        setKvExtraLocked("theme:" + fresh->id,
                         jsonStringify(Json::string(body.getStr("theme"))));
      saveDbLocked();
      Json root = Json::object();
      root.set("me", publicUserLocked(*fresh, onlineUsers(), fresh->id));
      eventData.set("user", publicUserLocked(*fresh, onlineUsers()));
      selfEventData.set("user",
                        publicUserLocked(*fresh, onlineUsers(), fresh->id));
      res = jsonResponse(200, root);
      if (body.find("theme"))
        res.headers.push_back(
            {"Set-Cookie", "hacko_theme=" + body.getStr("theme") +
                               cookieFlags(false, 31536000)});
    }
    broadcast("user_updated", eventData, nullptr);
    if (body.find("theme")) {
      std::vector<std::string> only = {user.id};
      broadcast("user_updated", selfEventData, &only);
    }
    return res;
  }
  if (route == "/api/channels" && method == "POST") {
    if (user.role == "guest")
      return errorResponse(403, "Guests cannot create channels.");
    if (!rateAllow("channel-create:" + user.id, 30, 3600))
      return errorResponse(429, "Slow down a bit.");
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    std::string name = normalizeChannelName(body.getStr("name"));
    std::string topic = trim(body.getStr("topic"));
    if (name.empty() || name.size() > 40)
      return errorResponse(400, "Channel name is not valid.");
    if (topic.size() > 120 || hasControl(topic, false) || !validUtf8(topic))
      return errorResponse(400, "Channel topic is not valid.");
    if (!bodyFieldIs(body, "private", Json::Bool) ||
        !bodyFieldIs(body, "orgId", Json::Str))
      return errorResponse(400, "Channel is not valid.");
    std::string orgId = trim(body.getStr("orgId"));
    if (orgId.empty()) orgId = kDefaultOrgId;
    std::vector<std::string> memberIds;
    const Json* ids = body.find("memberIds");
    if (!ids) ids = body.find("members");
    if (ids) {
      if (ids->type != Json::Arr || ids->arr.size() > 100)
        return errorResponse(400, "Members are not valid.");
      for (auto& item : ids->arr) {
        if (item.type != Json::Str) return errorResponse(400, "Members are not valid.");
        if (!containsId(memberIds, item.str)) memberIds.push_back(item.str);
      }
    }
    Channel channel;
    channel.id = makeId("c"); channel.name = name; channel.topic = topic;
    channel.createdBy = user.id; channel.created = nowMs();
    channel.isPrivate = body.getBool("private");
    channel.description = trim(body.getStr("description"));
    channel.category = trim(body.getStr("category"));
    channel.slowModeSec = body.getInt("slowModeSec");
    channel.readOnly = body.getBool("readOnly");
    if (channel.description.size() > 300 ||
        hasControl(channel.description, true) ||
        !validUtf8(channel.description) || channel.category.size() > 60 ||
        hasControl(channel.category, false) || !validUtf8(channel.category) ||
        channel.slowModeSec < 0 || channel.slowModeSec > 3600)
      return errorResponse(400, "Channel is not valid.");
    channel.membersSet = true;
    channel.members.push_back(user.id);
    Json eventData = Json::object();
    Response res;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      ensureOrgsLocked();
      std::vector<Org> orgs = loadOrgsLocked();
      const Org* org = findOrgIn(orgs, orgId);
      if (!org) return errorResponse(404, "Org not found.");
      if (!orgHasMember(*org, user.id))
        return errorResponse(403, "Join the org before creating a channel in it.");
      for (auto& c : g_db.channels)
        if (c.name == name) return errorResponse(409, "That channel already exists.");
      for (auto& id : memberIds) {
        const User* member = findUserLocked(id);
        if (!member || member->bot) return errorResponse(400, "Members are not valid.");
        if (orgId != kDefaultOrgId && !orgHasMember(*org, id))
          return errorResponse(403, "Channel members must be in the org.");
        if (!containsId(channel.members, id)) channel.members.push_back(id);
      }
      g_db.channels.push_back(channel);
      if (orgId != kDefaultOrgId) {
        std::map<std::string, std::string> map =
            loadChannelOrgsLocked();
        map[channel.id] = orgId;
        saveChannelOrgsLocked(map);
      }
      saveDbLocked();
      Json cj = channelJsonLocked(g_db.channels.back(), user);
      eventData.set("channel", cj);
      Json root = Json::object(); root.set("channel", cj);
      res = jsonResponse(201, root);
    }
    auditDetail("channel_created", "ip=" + req.ip + " user=" + user.username +
                " channel=" + channel.id + (channel.isPrivate ? " private=1" : " private=0"));
    broadcastToRoom("channel_created", eventData, channel.id);
    return res;
  }
  // /api/channels/<id>[/join|/leave|/invite|/members|/webhooks]
  if (parts.size() >= 3 && parts[0] == "api" && parts[1] == "channels") {
    std::string channelId = parts[2];
    std::string sub = parts.size() >= 4 ? parts[3] : "";
    if (parts.size() > 4 || !validRoomId(channelId))
      return errorResponse(404, "Channel not found.");
    Json body;
    if (method == "POST" || method == "PATCH") {
      if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    }
    if (sub.empty() && method == "PATCH") {
      if (!rateAllow("channel-edit:" + user.id, 60, 3600))
        return errorResponse(429, "Slow down a bit.");
      Channel updated;
      Response res;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Channel* channel = findChannelMutLocked(channelId);
        if (!channel) return errorResponse(404, "Channel not found.");
        std::string orgId = channelOrgIdLocked(channelId);
        if (orgId != kDefaultOrgId &&
            !isOrgMemberLocked(orgId, user.id))
          return errorResponse(403, "Only org members can do that.");
        if (channel->createdBy != user.id && !isModOrAbove(user))
          return errorResponse(403, "Only the channel creator or an admin can do that.");
        Channel next = *channel;
        if (body.find("name")) {
          next.name = normalizeChannelName(body.getStr("name"));
          if (next.name.empty() || next.name.size() > 40)
            return errorResponse(400, "Channel name is not valid.");
          for (auto& c : g_db.channels)
            if (c.id != channelId && c.name == next.name)
              return errorResponse(409, "That channel already exists.");
        }
        if (body.find("topic")) {
          next.topic = trim(body.getStr("topic"));
          if (next.topic.size() > 120 || hasControl(next.topic, false) ||
              !validUtf8(next.topic))
            return errorResponse(400, "Channel topic is not valid.");
        }
        if (body.find("description")) {
          next.description = trim(body.getStr("description"));
          if (next.description.size() > 300 ||
              hasControl(next.description, true) ||
              !validUtf8(next.description))
            return errorResponse(400, "Channel description is not valid.");
        }
        if (body.find("category")) {
          next.category = trim(body.getStr("category"));
          if (next.category.size() > 60 || hasControl(next.category, false) ||
              !validUtf8(next.category))
            return errorResponse(400, "Channel category is not valid.");
        }
        if (body.find("slowModeSec")) {
          if (!bodyFieldIs(body, "slowModeSec", Json::Num))
            return errorResponse(400, "Slow mode is not valid.");
          next.slowModeSec = body.getInt("slowModeSec");
          if (next.slowModeSec < 0 || next.slowModeSec > 3600)
            return errorResponse(400, "Slow mode is not valid.");
        }
        if (body.find("readOnly")) {
          if (!bodyFieldIs(body, "readOnly", Json::Bool))
            return errorResponse(400, "Channel is not valid.");
          next.readOnly = body.getBool("readOnly");
        }
        if (body.find("archived")) {
          if (!bodyFieldIs(body, "archived", Json::Bool))
            return errorResponse(400, "Channel is not valid.");
          next.archived = body.getBool("archived");
        }
        *channel = next;
        updated = next;
        saveDbLocked();
        Json root = Json::object();
        root.set("channel", channelJsonLocked(*channel, user));
        res = jsonResponse(200, root);
      }
      auditDetail("channel_updated", "ip=" + req.ip + " user=" + user.username +
                  " channel=" + channelId +
                  (updated.archived ? " archived=1" : " archived=0"));
      broadcastChannel("channel_updated", updated, user);
      return res;
    }
    if (sub == "join" && method == "POST") {
      if (!rateAllow("channel-join:" + user.id, 60, 3600))
        return errorResponse(429, "Slow down a bit.");
      Channel updated;
      Response res;
      Json welcomeMsg;
      bool hasWelcome = false;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Channel* channel = findChannelMutLocked(channelId);
        if (!channel) return errorResponse(404, "Channel not found.");
        std::string orgId = channelOrgIdLocked(channelId);
        if (orgId != kDefaultOrgId &&
            !isOrgMemberLocked(orgId, user.id))
          return errorResponse(403, "Join the org before joining that channel.");
        if (user.role == "guest" &&
            !isChannelMemberLocked(*channel, user.id))
          return errorResponse(403, "Guests can only use channels they are in.");
        if (channel->isPrivate && !isChannelMemberLocked(*channel, user.id))
          return errorResponse(403, "That channel is private.");
        if (channel->archived && !isChannelMemberLocked(*channel, user.id))
          return errorResponse(403, "Channel is archived.");
        bool wasMember = isChannelMemberLocked(*channel, user.id);
        size_t messagesBefore = g_db.messages.size();
        materializeMembersLocked(*channel);
        if (!containsId(channel->members, user.id)) channel->members.push_back(user.id);
        updated = *channel;
        if (!wasMember && !g_db.workspaceWelcome.empty()) {
          welcomeMsg = botMessageLocked(channelId, g_db.workspaceWelcome);
          hasWelcome = true;
        }
        saveChannelMembersLocked(channelId, messagesBefore);
        Json root = Json::object();
        root.set("channel", channelJsonLocked(*channel, user));
        res = jsonResponse(200, root);
      }
      if (hasWelcome) {
        Json data = Json::object(); data.set("message", welcomeMsg);
        broadcastToRoom("message", data, channelId);
      }
      broadcastChannel("channel_updated", updated, user);
      return res;
    }
    if (sub == "leave" && method == "POST") {
      Channel updated;
      Response res;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Channel* channel = findChannelMutLocked(channelId);
        if (!channel) return errorResponse(404, "Channel not found.");
        if (!isChannelMemberLocked(*channel, user.id))
          return errorResponse(400, "You are not in that channel.");
        size_t messagesBefore = g_db.messages.size();
        materializeMembersLocked(*channel);
        channel->members.erase(
            std::remove(channel->members.begin(), channel->members.end(), user.id),
            channel->members.end());
        updated = *channel;
        saveChannelMembersLocked(channelId, messagesBefore);
        Json root = Json::object();
        root.set("channel", channelJsonLocked(*channel, user));
        root.set("ok", Json::boolean(true));
        res = jsonResponse(200, root);
      }
      broadcastChannel("channel_updated", updated, user);
      // The leaver may no longer be in the room audience; tell them directly.
      Json data = Json::object();
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        const Channel* fresh = findChannelLocked(channelId);
        if (fresh) data.set("channel", channelJsonLocked(*fresh, user));
      }
      std::vector<std::string> only{user.id};
      broadcast("channel_updated", data, &only);
      return res;
    }
    if (sub == "invite" && method == "POST") {
      if (!rateAllow("channel-invite:" + user.id, 60, 3600))
        return errorResponse(429, "Slow down a bit.");
      std::string targetId = body.getStr("userId");
      Channel updated;
      User target;
      Response res;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Channel* channel = findChannelMutLocked(channelId);
        if (!channel) return errorResponse(404, "Channel not found.");
        if (user.role == "guest")
          return errorResponse(403, "Guests cannot invite people.");
        std::string orgId = channelOrgIdLocked(channelId);
        if (orgId != kDefaultOrgId &&
            !isOrgMemberLocked(orgId, user.id))
          return errorResponse(403, "Only org members can do that.");
        if (channel->isPrivate && !isModOrAbove(user) &&
            channel->createdBy != user.id)
          return errorResponse(403,
              "Only a mod, admin or the channel creator can invite "
              "people to a private channel.");
        if (!channel->isPrivate &&
            !isChannelMemberLocked(*channel, user.id) &&
            !isAdminOrAbove(user))
          return errorResponse(403, "Only members can invite people.");
        const User* found = targetId.empty() ? nullptr : findUserLocked(targetId);
        if (!found && !body.getStr("username").empty())
          found = findUsernameLocked(toLower(trim(body.getStr("username"))));
        if (!found || found->bot) return errorResponse(400, "User not found.");
        if (found->banned)
          return errorResponse(403, "That user is banned.");
        if (orgId != kDefaultOrgId &&
            !isOrgMemberLocked(orgId, found->id))
          return errorResponse(403,
              "That user is not in the org yet.");
        target = *found;
        materializeMembersLocked(*channel);
        if (!containsId(channel->members, target.id))
          channel->members.push_back(target.id);
        updated = *channel;
        saveDbLocked();
        Json root = Json::object();
        root.set("channel", channelJsonLocked(*channel, user));
        root.set("ok", Json::boolean(true));
        res = jsonResponse(200, root);
      }
      auditDetail("channel_invite", "ip=" + req.ip + " user=" + user.username +
                  " channel=" + channelId + " target=" + target.username);
      broadcastChannel("channel_updated", updated, user);
      Json invite = Json::object();
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        const Channel* fresh = findChannelLocked(channelId);
        if (fresh) invite.set("channel", channelJsonLocked(*fresh, target));
      }
      std::vector<std::string> only{target.id};
      broadcast("channel_invite", invite, &only);
      return res;
    }
    if (sub == "members" && method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel) return errorResponse(404, "Channel not found.");
      if (!canSeeChannelLocked(user, *channel))
        return errorResponse(403, "No access to that channel.");
      auto online = onlineUsers();
      Json members = Json::array();
      for (auto& id : effectiveMembersLocked(*channel)) {
        const User* member = findUserLocked(id);
        if (member) members.arr.push_back(publicUserLocked(*member, online));
      }
      Json root = Json::object(); root.set("members", members);
      return jsonResponse(200, root);
    }
    if (sub == "webhooks" && method == "GET") {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel) return errorResponse(404, "Channel not found.");
      std::string orgId = channelOrgIdLocked(channelId);
      if (user.role == "guest" ||
          (orgId != kDefaultOrgId &&
           !isOrgMemberLocked(orgId, user.id)) ||
          (!isModOrAbove(user) && channel->createdBy != user.id))
        return errorResponse(403,
            "Only a mod, admin or the channel creator can see webhooks.");
      Json list = Json::array();
      for (auto& w : g_db.webhooks) {
        if (w.channelId != channelId) continue;
        Json j = Json::object();
        j.set("id", Json::string(w.id));
        j.set("name", Json::string(w.name));
        j.set("channelId", Json::string(w.channelId));
        j.set("url", Json::string("/api/webhooks/" + w.id));
        j.set("createdBy", Json::string(w.createdBy));
        j.set("created", Json::number(static_cast<double>(w.created)));
        list.arr.push_back(j);
      }
      Json root = Json::object(); root.set("webhooks", list);
      return jsonResponse(200, root);
    }
    if (sub == "webhooks" && method == "POST") {
      if (!rateAllow("webhook-create:" + user.id, 30, 3600))
        return errorResponse(429, "Slow down a bit.");
      std::string name = trim(body.getStr("name"));
      if (name.empty()) name = "Webhook";
      if (name.size() > 40 || hasControl(name, false) || !validUtf8(name))
        return errorResponse(400, "Webhook name is not valid.");
      std::string token = randomHex(32);
      Webhook hook;
      hook.id = makeId("wh"); hook.channelId = channelId; hook.name = name;
      hook.tokenHash = toHex(sha256(token));
      hook.createdBy = user.id; hook.created = nowMs();
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        const Channel* channel = findChannelLocked(channelId);
        if (!channel) return errorResponse(404, "Channel not found.");
        std::string orgId = channelOrgIdLocked(channelId);
        if (user.role == "guest" ||
            (orgId != kDefaultOrgId &&
             !isOrgMemberLocked(orgId, user.id)) ||
            (!isModOrAbove(user) && channel->createdBy != user.id))
          return errorResponse(403,
              "Only a mod, admin or the channel creator can add "
              "webhooks.");
        g_db.webhooks.push_back(hook);
        saveDbLocked();
      }
      auditDetail("webhook_created", "ip=" + req.ip + " user=" + user.username +
                  " channel=" + channelId + " webhook=" + hook.id);
      Json j = Json::object();
      j.set("id", Json::string(hook.id));
      j.set("name", Json::string(hook.name));
      j.set("channelId", Json::string(hook.channelId));
      j.set("url", Json::string("/api/webhooks/" + hook.id));
      j.set("token", Json::string(token));
      j.set("createdBy", Json::string(hook.createdBy));
      j.set("created", Json::number(static_cast<double>(hook.created)));
      Json root = Json::object(); root.set("webhook", j);
      return jsonResponse(201, root);
    }
    return errorResponse(404, "Channel not found.");
  }
  if (parts.size() == 3 && parts[0] == "api" && parts[1] == "webhooks" &&
      method == "DELETE") {
    std::string webhookId = parts[2];
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      auto it = std::find_if(g_db.webhooks.begin(), g_db.webhooks.end(),
                             [&](const Webhook& w) { return w.id == webhookId; });
      if (it == g_db.webhooks.end()) return errorResponse(404, "Webhook not found.");
      const Channel* hookChannel = findChannelLocked(it->channelId);
      std::string orgId = channelOrgIdLocked(it->channelId);
      if (user.role == "guest" ||
          (orgId != kDefaultOrgId &&
           !isOrgMemberLocked(orgId, user.id)) ||
          (!isModOrAbove(user) &&
           !(hookChannel && hookChannel->createdBy == user.id)))
        return errorResponse(403,
            "Only a mod, admin or the channel creator can do that.");
      g_db.webhooks.erase(it);
      saveDbLocked();
    }
    auditDetail("webhook_deleted", "ip=" + req.ip + " user=" + user.username +
                " webhook=" + webhookId);
    return jsonResponse(200, okJson);
  }
  if (route == "/api/upload" && method == "POST") {
    if (!rateAllow("upload:" + user.id, 60, 3600))
      return errorResponse(429, "Slow down a bit.");
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    std::string clean, ext;
    if (!sanitizeUploadName(body.getStr("name"), clean, ext))
      return errorResponse(400, "That file type is not allowed.");
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      AuthPolicy policy = loadAuthPolicyLocked();
      if (!policy.fileTypes.empty() &&
          !containsId(policy.fileTypes, ext))
        return errorResponse(400, "That file type is not allowed.");
    }
    // 5 MB decoded is about 7 MB of base64.
    if (body.getStr("dataBase64").size() > (MAX_UPLOAD_BYTES / 3 + 1) * 4 + 4)
      return errorResponse(413, "File is too large. Max 5 MB.");
    std::string data;
    if (!base64Decode(body.getStr("dataBase64"), data))
      return errorResponse(400, "File data is not valid or the file is too large.");
    if (data.size() > MAX_UPLOAD_BYTES)
      return errorResponse(413, "File is too large. Max 5 MB.");
    if (!magicOk(ext, data))
      return errorResponse(400, "File contents do not match the file type.");
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      long long used = 0;
      for (auto& f : g_db.files) if (f.uploaderId == user.id) used += f.size;
      if (used + static_cast<long long>(data.size()) > 100LL * 1024 * 1024)
        return errorResponse(413, "Storage quota exceeded.");
    }
    if (!ensureUploadDir()) return errorResponse(500, "Server error.");
    FileMeta file;
    file.id = makeId("f"); file.name = clean;
    file.size = static_cast<long long>(data.size());
    file.type = mimeForExt(ext);
    file.storedName = randomHex(16) + "." + ext;
    file.uploaderId = user.id; file.created = nowMs();
    std::string path = uploadDirPath() + "/" + file.storedName;
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return errorResponse(500, "Server error.");
    size_t off = 0;
    bool wrote = true;
    while (off < data.size()) {
      ssize_t w = write(fd, data.data() + off, data.size() - off);
      if (w <= 0) { wrote = false; break; }
      off += static_cast<size_t>(w);
    }
    if (fsync(fd) != 0) { /* still keep the file */ }
    close(fd);
    if (!wrote) {
      unlink(path.c_str());
      return errorResponse(500, "Server error.");
    }
    chmod(path.c_str(), 0600);
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      g_db.files.push_back(file);
      if (!saveDbLocked()) {
        g_db.files.pop_back();
        unlink(path.c_str());
        return errorResponse(500, "Server error.");
      }
    }
    auditDetail("upload", "ip=" + req.ip + " user=" + user.username +
                " file=" + file.id + " size=" + std::to_string(file.size));
    Json root = Json::object(); root.set("file", fileJson(file));
    return jsonResponse(201, root);
  }
  if (parts.size() == 3 && parts[0] == "api" && parts[1] == "files" &&
      (method == "GET" || method == "HEAD")) {
    FileMeta file;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      bool found = false;
      for (auto& f : g_db.files)
        if (f.id == parts[2]) { file = f; found = true; }
      if (!found || !fileAccessLocked(user, file))
        return errorResponse(404, "File not found.");
    }
    // Stored names are random hex plus an allowlisted extension. Check anyway
    // so a hand-edited data file cannot point outside the upload dir.
    if (file.storedName.find('/') != std::string::npos ||
        file.storedName.find('\\') != std::string::npos ||
        file.storedName.find("..") != std::string::npos)
      return errorResponse(404, "File not found.");
    std::ifstream in(uploadDirPath() + "/" + file.storedName, std::ios::binary);
    if (!in) return errorResponse(404, "File not found.");
    std::stringstream ss;
    ss << in.rdbuf();
    Response res;
    res.status = 200;
    res.body = ss.str();
    res.contentType = file.type;
    res.cspOverride = "sandbox; default-src 'none'";
    res.cacheOverride = "private, max-age=3600";
    size_t dot = file.name.rfind('.');
    bool image = dot != std::string::npos &&
                 isImageExt(toLower(file.name.substr(dot + 1)));
    bool audio = file.type.rfind("audio/", 0) == 0;
    std::string disposition = (image || audio) ? "inline" : "attachment";
    disposition += "; filename=\"" + file.name + "\"";
    res.headers.push_back({"Content-Disposition", disposition});
    return res;
  }
  if (route == "/api/messages" && method == "GET") {
    std::string room = query.count("room") ? query["room"] : "";
    std::string parentId = query.count("parentId") ? query["parentId"] : "";
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!canAccessRoomLocked(user, room))
      return errorResponse(403, "No access to that room.");
    long long around = query.count("around")
        ? std::strtoll(query["around"].c_str(), nullptr, 10) : 0;
    std::vector<const Message*> msgs;
    for (auto& m : g_db.messages) {
      if (authorHiddenLocked(user.id, m.authorId) && m.id != parentId) continue;
      if (!parentId.empty()) {
        if (m.room == room && (m.id == parentId || m.parentId == parentId)) msgs.push_back(&m);
      } else if (m.room == room && m.parentId.empty()) msgs.push_back(&m);
    }
    std::sort(msgs.begin(), msgs.end(),
              [](const Message* a, const Message* b) { return a->ts < b->ts; });
    if (around > 0 && msgs.size() > 100) {
      size_t center = 0;
      while (center < msgs.size() && msgs[center]->ts < around) center++;
      size_t begin = center > 50 ? center - 50 : 0;
      if (begin + 100 > msgs.size()) begin = msgs.size() - 100;
      msgs.erase(msgs.begin(), msgs.begin() + static_cast<long>(begin));
      if (msgs.size() > 100) msgs.resize(100);
    } else if (msgs.size() > 300) {
      msgs.erase(msgs.begin(), msgs.end() - 300);
    }
    Json list = Json::array();
    for (auto* m : msgs) list.arr.push_back(decorateMessageLocked(*m, user.id));
    Json root = Json::object(); root.set("messages", list);
    return jsonResponse(200, root);
  }
  if (route == "/api/messages" && method == "POST") {
    if (!loadtestOk(req.ip, req.header("x-hacko-loadtest")) &&
        !rateAllow("msg:" + user.id, 120, 60))
      return errorResponse(429, "Slow down a bit.");
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    std::string room = body.getStr("room");
    std::string text = trim(body.getStr("text"));
    std::string parentId = body.getStr("parentId");
    std::string quoteId = body.getStr("quoteId");
    long long sendAt = body.getInt("sendAt");
    long long repeatSec = body.getInt("repeatSec");
    if (repeatSec < 0 || repeatSec > 30LL * 24 * 3600)
      return errorResponse(400, "Repeat time is not valid.");
    bool hasAttachments = body.find("attachments") &&
        body.find("attachments")->type == Json::Arr &&
        !body.find("attachments")->arr.empty();
    if (text.empty() && !hasAttachments) return errorResponse(400, "Message is empty.");
    if (text.size() > MAX_MESSAGE_BYTES) return errorResponse(400, "Message is too long.");
    if (hasControl(text, true) || !validUtf8(text))
      return errorResponse(400, "Message contains invalid characters.");
    if (sendAt > 0 && sendAt <= nowMs())
      return errorResponse(400, "Send time is in the past.");
    if (sendAt > nowMs() + 30LL * 24 * 3600 * 1000)
      return errorResponse(400, "Send time is too far ahead.");
    Message msg;
    msg.id = makeId("m"); msg.room = room; msg.authorId = user.id;
    msg.text = text; msg.ts = nowMs();
    Json decorated, parentDecorated;
    bool hasParent = false;
    Scheduled scheduled;
    bool isScheduled = sendAt > 0;
    std::vector<Json> botReplies;
    std::vector<std::pair<std::string, Json>> keywordHits;
    std::vector<GeneratedMsg> workflowMsgs;
    std::vector<std::pair<std::vector<std::string>, Json>> groupMentions;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!canAccessRoomLocked(user, room))
        return errorResponse(403, "No access to that room.");
      if (!canPostRoomLocked(user, room)) {
        const Channel* channel = findChannelLocked(room);
        if (channel && channel->archived)
          return errorResponse(403, "Channel is archived.");
        return errorResponse(403, "Join the channel to post.");
      }
      {
        const User* fresh = findUserLocked(user.id);
        int blockStatus = 403;
        std::string reason = fresh
            ? postBlockReasonLocked(*fresh, room, text, blockStatus) : "";
        if (!reason.empty()) return errorResponse(blockStatus, reason);
      }
      std::vector<Attachment> attachments;
      std::string attachError;
      if (!resolveAttachmentsLocked(user, body, attachments, attachError))
        return errorResponse(400, attachError);
      msg.attachments = attachments;
      if (!parentId.empty()) {
        const Message* parent = nullptr;
        for (auto& m : g_db.messages) if (m.id == parentId) parent = &m;
        if (!parent || parent->room != room)
          return errorResponse(400, "Thread not found.");
        msg.parentId = parent->parentId.empty() ? parent->id : parent->parentId;
        hasParent = true;
      }
      if (!quoteId.empty()) {
        const Message* quoted = nullptr;
        for (auto& m : g_db.messages) if (m.id == quoteId) quoted = &m;
        if (!quoted || quoted->deleted || quoted->room != room)
          return errorResponse(400, "Quoted message not found.");
        msg.quoteId = quoteId;
      }
      if (isScheduled) {
        scheduled.id = makeId("s"); scheduled.userId = user.id;
        scheduled.room = room; scheduled.text = text;
        scheduled.parentId = msg.parentId; scheduled.sendAt = sendAt;
        scheduled.quoteId = msg.quoteId;
        scheduled.repeatSec = repeatSec;
        scheduled.attachments = attachments;
        g_db.scheduled.push_back(scheduled);
        if (!saveDbLocked())
          return errorResponse(500, "Could not save. Try again.");
      } else {
        size_t messagesBefore = g_db.messages.size();
        g_db.messages.push_back(msg);
        g_db.reads[user.id][room] = msg.ts;
        notePostedLocked(user, room);
        // Custom slash commands.
        if (text.size() > 1 && text[0] == '/') {
          std::string name = toLower(text.substr(1, text.find_first_of(" \t\n") == std::string::npos
              ? std::string::npos : text.find_first_of(" \t\n") - 1));
          for (auto& cmd : g_db.commands)
            if (cmd.name == name)
              botReplies.push_back(botMessageLocked(room, cmd.response));
        }
        // Autoreplies, at most one per room every 10 seconds.
        if (botReplies.empty()) {
          std::string lower = toLower(text);
          for (auto& reply : g_db.autoreplies) {
            if (lower.find(toLower(reply.keyword)) == std::string::npos) continue;
            long long last = g_lastAutoreplyAt[room];
            if (nowMs() - last < 10000) break;
            g_lastAutoreplyAt[room] = nowMs();
            botReplies.push_back(botMessageLocked(room, reply.response));
            break;
          }
        }
        // Keyword alerts for other users.
        {
          std::string lower = toLower(text);
          for (auto& alert : g_db.keywordAlerts) {
            if (alert.userId == user.id) continue;
            if (lower.find(toLower(alert.keyword)) == std::string::npos) continue;
            const User* target = findUserLocked(alert.userId);
            if (!target || target->banned ||
                authorHiddenLocked(alert.userId, user.id) ||
                !canAccessRoomLocked(*target, room)) continue;
            Json data = Json::object();
            data.set("keyword", Json::string(alert.keyword));
            data.set("room", Json::string(room));
            data.set("messageId", Json::string(msg.id));
            data.set("authorId", Json::string(user.id));
            keywordHits.push_back({alert.userId, data});
          }
        }
        // User group mentions.
        {
          std::string lower = toLower(text);
          for (auto& extra : g_db.extras) {
            if (extra.kind != "user_group") continue;
            Json data;
            if (!extraData(extra, data)) continue;
            std::string handle = toLower(trim(data.getStr("handle")));
            if (!handle.empty() && handle[0] == '@') handle = handle.substr(1);
            if (handle.empty() ||
                lower.find("@" + handle) == std::string::npos)
              continue;
            const Json* members = data.find("members");
            if (!members || members->type != Json::Arr) continue;
            std::vector<std::string> audience;
            for (auto& member : members->arr) {
              if (member.type != Json::Str || member.str == user.id) continue;
              const User* target = findUserLocked(member.str);
              if (target && !target->banned &&
                  !authorHiddenLocked(member.str, user.id) &&
                  canAccessRoomLocked(*target, room) &&
                  !containsId(audience, member.str))
                audience.push_back(member.str);
            }
            if (audience.empty()) continue;
            Json mention = Json::object();
            mention.set("room", Json::string(room));
            mention.set("messageId", Json::string(msg.id));
            mention.set("group", Json::string(handle));
            mention.set("groupId", Json::string(extra.id));
            mention.set("authorId", Json::string(user.id));
            groupMentions.push_back({audience, mention});
          }
        }
        // Keyword workflows in this room, at most 3, paced 10 seconds
        // each. Generated messages carry the workflow marker and are
        // created directly, so they never retrigger a workflow.
        if (!user.bot &&
            text.rfind(WORKFLOW_MARKER, 0) != 0) {
          std::string lower = toLower(text);
          std::vector<Extra> matching;
          for (auto& extra : g_db.extras) {
            if (extra.kind != "workflow" || extra.room != room) continue;
            Json data;
            if (!extraData(extra, data)) continue;
            if (data.getStr("triggerType", data.getStr("trigger")) != "keyword")
              continue;
            std::string trigger = toLower(trim(
                data.getStr("keyword", data.getStr("triggerWord"))));
            if (trigger.empty() && !data.getStr("triggerType").empty())
              trigger = toLower(trim(data.getStr("trigger")));
            if (trigger.empty() ||
                lower.find(trigger) == std::string::npos)
              continue;
            matching.push_back(extra);
            if (matching.size() >= 3) break;
          }
          for (auto& workflow : matching) {
            long long last = g_workflowLastRunAt[workflow.id];
            if (nowMs() - last < 10000) continue;
            const User* owner = findUserLocked(workflow.ownerId);
            if (!owner || owner->bot || !canPostRoomLocked(*owner, room))
              continue;
            int ran = 0;
            std::string error;
            std::vector<GeneratedMsg> generated;
            if (runWorkflowStepsLocked(workflow, *owner, generated, ran,
                                       error)) {
              g_workflowLastRunAt[workflow.id] = nowMs();
              for (auto& generatedMsg : generated)
                workflowMsgs.push_back(generatedMsg);
            }
          }
        }
        if (!saveNewMessagesLocked(messagesBefore, user.id, room,
                                   msg.ts))
          return errorResponse(500, "Could not save. Try again.");
        for (auto& m : g_db.messages)
          if (m.id == msg.id) decorated = decorateMessageLocked(m, user.id);
        if (hasParent) {
          for (auto& m : g_db.messages)
            if (m.id == msg.parentId) parentDecorated = decorateMessageLocked(m);
        }
      }
    }
    if (isScheduled) {
      auditDetail("scheduled_created", "ip=" + req.ip + " user=" + user.username +
                  " room=" + room);
      Json root = Json::object(); root.set("scheduled", scheduledJson(scheduled));
      return jsonResponse(201, root);
    }
    Json eventData = Json::object(); eventData.set("message", decorated);
    broadcastToRoom("message", eventData, room);
    for (auto& reply : botReplies) {
      Json data = Json::object(); data.set("message", reply);
      broadcastToRoom("message", data, room);
    }
    for (auto& hit : keywordHits) {
      std::vector<std::string> only{hit.first};
      broadcast("keyword_alert", hit.second, &only);
    }
    for (auto& generatedMsg : workflowMsgs) {
      Json data = Json::object();
      data.set("message", generatedMsg.decorated);
      broadcastToRoom("message", data, generatedMsg.room);
    }
    for (auto& mention : groupMentions)
      broadcast("mention", mention.second, &mention.first);
    if (hasParent) {
      Json parentData = Json::object(); parentData.set("message", parentDecorated);
      broadcastToRoom("message_update", parentData, room);
    }
    Json root = Json::object(); root.set("message", decorated);
    return jsonResponse(201, root);
  }
  if (route == "/api/polls" && method == "POST") {
    if (!loadtestOk(req.ip, req.header("x-hacko-loadtest")) &&
        !rateAllow("msg:" + user.id, 120, 60))
      return errorResponse(429, "Slow down a bit.");
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    std::string room = body.getStr("room");
    std::string question = trim(body.getStr("question"));
    if (question.empty() || question.size() > 300 || hasControl(question, true) ||
        !validUtf8(question))
      return errorResponse(400, "Question is not valid.");
    const Json* options = body.find("options");
    if (!options || options->type != Json::Arr || options->arr.size() < 2 ||
        options->arr.size() > 10)
      return errorResponse(400, "A poll needs 2 to 10 options.");
    Message msg;
    msg.id = makeId("m"); msg.room = room; msg.authorId = user.id;
    msg.type = "poll"; msg.text = question; msg.pollQuestion = question;
    msg.pollAnonymous = body.getBool("anonymous");
    msg.pollMultiple = body.getBool("multiple");
    msg.ts = nowMs();
    for (auto& item : options->arr) {
      if (item.type != Json::Str) return errorResponse(400, "Options are not valid.");
      std::string optionText = trim(item.str);
      if (optionText.empty() || optionText.size() > 120 ||
          hasControl(optionText, false) || !validUtf8(optionText))
        return errorResponse(400, "Options are not valid.");
      PollOption option;
      option.text = optionText;
      msg.pollOptions.push_back(option);
    }
    Json decorated;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!canAccessRoomLocked(user, room))
        return errorResponse(403, "No access to that room.");
      if (!canPostRoomLocked(user, room))
        return errorResponse(403, "Join the channel to post.");
      {
        const User* fresh = findUserLocked(user.id);
        int blockStatus = 403;
        std::string reason = fresh
            ? postBlockReasonLocked(*fresh, room, question, blockStatus) : "";
        if (!reason.empty()) return errorResponse(blockStatus, reason);
      }
      size_t messagesBefore = g_db.messages.size();
      g_db.messages.push_back(msg);
      g_db.reads[user.id][room] = msg.ts;
      notePostedLocked(user, room);
      saveNewMessagesLocked(messagesBefore, user.id, room, msg.ts);
      decorated = decorateMessageLocked(g_db.messages.back(), user.id);
    }
    Json eventData = Json::object(); eventData.set("message", decorated);
    broadcastToRoom("message", eventData, room);
    Json root = Json::object(); root.set("message", decorated);
    return jsonResponse(201, root);
  }
  if (parts.size() == 4 && parts[0] == "api" && parts[1] == "polls" &&
      parts[3] == "vote" && method == "POST") {
    if (!rateAllow("vote:" + user.id, 120, 60))
      return errorResponse(429, "Slow down a bit.");
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    std::vector<long long> optionIndexes;
    const Json* optionsField = body.find("options");
    const Json* optionField = body.find("option");
    if (optionsField && optionsField->type == Json::Arr) {
      for (auto& item : optionsField->arr) {
        if (item.type != Json::Num)
          return errorResponse(400, "Option is not valid.");
        optionIndexes.push_back(static_cast<long long>(item.num));
      }
    } else if (optionField && optionField->type == Json::Num) {
      optionIndexes.push_back(static_cast<long long>(optionField->num));
    }
    if (optionIndexes.empty() || optionIndexes.size() > 10)
      return errorResponse(400, "Option is not valid.");
    Json decorated;
    std::string room;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      Message* msg = findMessageMutLocked(parts[2]);
      if (!msg || msg->deleted || msg->type != "poll" ||
          !canAccessRoomLocked(user, msg->room))
        return errorResponse(404, "Poll not found.");
      if (!canPostRoomLocked(user, msg->room))
        return errorResponse(403, "Join the channel to vote.");
      if (msg->pollClosed) return errorResponse(403, "That poll is closed.");
      if (!msg->pollMultiple && optionIndexes.size() > 1)
        return errorResponse(400, "Pick one option.");
      for (long long optionIndex : optionIndexes)
        if (optionIndex < 0 ||
            optionIndex >= static_cast<long long>(msg->pollOptions.size()))
          return errorResponse(400, "Option is not valid.");
      for (auto& option : msg->pollOptions)
        option.votes.erase(
            std::remove(option.votes.begin(), option.votes.end(), user.id),
            option.votes.end());
      for (long long optionIndex : optionIndexes) {
        auto& votes = msg->pollOptions[static_cast<size_t>(optionIndex)].votes;
        if (!containsId(votes, user.id)) votes.push_back(user.id);
      }
      room = msg->room;
      saveDbLocked();
      decorated = decorateMessageLocked(*msg, user.id);
    }
    Json eventData = Json::object(); eventData.set("message", decorated);
    broadcastToRoom("message_update", eventData, room);
    Json root = Json::object(); root.set("message", decorated);
    return jsonResponse(200, root);
  }
  // /api/messages/<id>[/react|/pin|/save|/forward]
  if (parts.size() >= 3 && parts[0] == "api" && parts[1] == "messages") {
    std::string msgId = parts[2];
    std::string sub = parts.size() >= 4 ? parts[3] : "";
    if (parts.size() > 4 || !validRoomId(msgId))
      return errorResponse(404, "Message not found.");
    Json body;
    if (method == "POST" || method == "PATCH") {
      if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    }
    if (sub == "forward" && method == "POST") {
      if (!loadtestOk(req.ip, req.header("x-hacko-loadtest")) &&
        !rateAllow("msg:" + user.id, 120, 60))
        return errorResponse(429, "Slow down a bit.");
      std::string destRoom = body.getStr("room");
      Json decorated;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Message* source = findMessageMutLocked(msgId);
        if (!source || source->deleted || !canAccessRoomLocked(user, source->room))
          return errorResponse(404, "Message not found.");
        if (!canAccessRoomLocked(user, destRoom))
          return errorResponse(403, "No access to that room.");
        if (!canPostRoomLocked(user, destRoom))
          return errorResponse(403, "Join the channel to post.");
        {
          const User* fresh = findUserLocked(user.id);
          int blockStatus = 403;
          std::string reason = fresh ? postBlockReasonLocked(
              *fresh, destRoom, source->text, blockStatus) : "";
          if (!reason.empty()) return errorResponse(blockStatus, reason);
        }
        const User* author = findUserLocked(source->authorId);
        Message msg;
        msg.id = makeId("m"); msg.room = destRoom; msg.authorId = user.id;
        msg.text = source->text; msg.ts = nowMs();
        msg.attachments = source->attachments;
        msg.hasForward = true;
        msg.forwardedRoom = source->room;
        msg.forwardedAuthor = !source->webhookName.empty() ? source->webhookName
                              : (author ? author->displayName : "unknown");
        g_db.messages.push_back(msg);
        g_db.reads[user.id][destRoom] = msg.ts;
        saveDbLocked();
        decorated = decorateMessageLocked(g_db.messages.back(), user.id);
      }
      auditDetail("message_forwarded", "ip=" + req.ip + " user=" + user.username +
                  " room=" + destRoom);
      Json eventData = Json::object(); eventData.set("message", decorated);
      broadcastToRoom("message", eventData, destRoom);
      Json root = Json::object(); root.set("message", decorated);
      return jsonResponse(201, root);
    }
    if (sub == "pin" && method == "POST") {
      if (!rateAllow("pin:" + user.id, 120, 60))
        return errorResponse(429, "Slow down a bit.");
      Json decorated;
      std::string room;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Message* msg = findMessageMutLocked(msgId);
        if (!msg || msg->deleted || !canAccessRoomLocked(user, msg->room))
          return errorResponse(404, "Message not found.");
        if (!isJoinedRoomLocked(user, msg->room))
          return errorResponse(403, "Join the channel to pin messages.");
        msg->pinned = body.find("pinned") ? body.getBool("pinned") : !msg->pinned;
        room = msg->room;
        saveDbLocked();
        decorated = decorateMessageLocked(*msg, user.id);
      }
      auditDetail("message_pin", "ip=" + req.ip + " user=" + user.username +
                  " room=" + room);
      Json eventData = Json::object(); eventData.set("message", decorated);
      broadcastToRoom("message_update", eventData, room);
      Json root = Json::object(); root.set("message", decorated);
      return jsonResponse(200, root);
    }
    if (sub == "save" && method == "POST") {
      if (!rateAllow("save:" + user.id, 120, 60))
        return errorResponse(429, "Slow down a bit.");
      Json decorated;
      std::vector<std::string> saved;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Message* msg = findMessageMutLocked(msgId);
        if (!msg || msg->deleted || !canAccessRoomLocked(user, msg->room))
          return errorResponse(404, "Message not found.");
        User* fresh = findUserMutLocked(user.id);
        if (!fresh) return errorResponse(401, "Not logged in.");
        bool want = body.find("saved") ? body.getBool("saved")
                                       : !containsId(fresh->savedMessageIds, msgId);
        fresh->savedMessageIds.erase(
            std::remove(fresh->savedMessageIds.begin(), fresh->savedMessageIds.end(),
                        msgId),
            fresh->savedMessageIds.end());
        if (want) fresh->savedMessageIds.push_back(msgId);
        saved = fresh->savedMessageIds;
        saveDbLocked();
        decorated = decorateMessageLocked(*msg, user.id);
      }
      Json root = Json::object();
      root.set("message", decorated);
      root.set("saved", strListJson(saved));
      root.set("ok", Json::boolean(true));
      return jsonResponse(200, root);
    }
    if (!sub.empty() && sub != "react")
      return errorResponse(404, "Message not found.");
    Json decorated;
    std::string room;
    bool adminDelete = false;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      Message* msg = findMessageMutLocked(msgId);
      if (!msg || !canAccessRoomLocked(user, msg->room))
        return errorResponse(404, "Message not found.");
      room = msg->room;
      if (sub == "react" && method == "POST") {
        if (!rateAllow("react:" + user.id, 120, 60))
          return errorResponse(429, "Slow down a bit.");
        if (msg->deleted) return errorResponse(400, "Message is deleted.");
        if (!canPostRoomLocked(user, msg->room))
          return errorResponse(403, "Join the channel to react.");
        std::string emoji = body.getStr("emoji");
        if (!validEmoji(emoji)) return errorResponse(400, "That reaction is not allowed.");
        if (emoji.size() >= 3 && emoji.front() == ':') {
          std::string name = emoji.substr(1, emoji.size() - 2);
          bool known = false;
          for (auto& e : g_db.emoji) if (e.name == name) known = true;
          if (!known) return errorResponse(400, "That reaction is not allowed.");
        }
        auto& list = msg->reactions[emoji];
        auto it = std::find(list.begin(), list.end(), user.id);
        if (it != list.end()) list.erase(it); else list.push_back(user.id);
        if (list.empty()) msg->reactions.erase(emoji);
      } else if (sub.empty() && method == "PATCH") {
        if (msg->deleted)
          return errorResponse(400, "Message is deleted.");
        if (msg->authorId != user.id)
          return errorResponse(403, "You can only edit your own messages.");
        if (msg->type != "text")
          return errorResponse(400, "That message cannot be edited.");
        std::string text = trim(body.getStr("text"));
        if (text.empty() && msg->attachments.empty())
          return errorResponse(400, "Message is empty.");
        if (text.size() > MAX_MESSAGE_BYTES)
          return errorResponse(400, "Message is too long.");
        if (hasControl(text, true) || !validUtf8(text))
          return errorResponse(400, "Message contains invalid characters.");
        if (msg->text != text)
          msg->editHistory.push_back({nowMs(), msg->text});
        msg->text = text;
        msg->edited = true;
      } else if (sub.empty() && method == "DELETE") {
        if (msg->authorId != user.id && !isModOrAbove(user))
          return errorResponse(403, "You can only delete your own messages.");
        adminDelete = msg->authorId != user.id;
        msg->deleted = true;
        msg->text.clear();
        msg->editHistory.clear();
        msg->pinned = false;
      } else {
        return errorResponse(405, "Method not allowed.");
      }
      saveDbLocked();
      decorated = decorateMessageLocked(*msg, user.id);
    }
    if (adminDelete)
      auditDetail("admin_delete_message", "ip=" + req.ip + " user=" + user.username +
                  " room=" + room + " message=" + msgId);
    Json eventData = Json::object(); eventData.set("message", decorated);
    broadcastToRoom("message_update", eventData, room);
    Json root = Json::object(); root.set("message", decorated);
    return jsonResponse(200, root);
  }
  if (route == "/api/pins" && method == "GET") {
    std::string room = query.count("room") ? query["room"] : "";
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!canAccessRoomLocked(user, room))
      return errorResponse(403, "No access to that room.");
    std::vector<const Message*> msgs;
    for (auto& m : g_db.messages)
      if (m.room == room && m.pinned && !m.deleted) msgs.push_back(&m);
    std::sort(msgs.begin(), msgs.end(),
              [](const Message* a, const Message* b) { return a->ts < b->ts; });
    Json list = Json::array();
    for (auto* m : msgs) list.arr.push_back(decorateMessageLocked(*m, user.id));
    Json root = Json::object(); root.set("messages", list);
    return jsonResponse(200, root);
  }
  if (route == "/api/saved" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    const User* fresh = findUserLocked(user.id);
    Json list = Json::array();
    if (fresh) {
      for (auto it = fresh->savedMessageIds.rbegin();
           it != fresh->savedMessageIds.rend(); ++it) {
        for (auto& m : g_db.messages) {
          if (m.id == *it && !m.deleted && canAccessRoomLocked(user, m.room)) {
            Json decorated = decorateMessageLocked(m, user.id);
            std::string roomName = "Direct message";
            for (auto& c : g_db.channels)
              if (c.id == m.room) roomName = "#" + c.name;
            decorated.set("roomName", Json::string(roomName));
            list.arr.push_back(decorated);
          }
        }
      }
    }
    Json root = Json::object(); root.set("messages", list);
    return jsonResponse(200, root);
  }
  if (route == "/api/reminders" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& r : g_db.reminders)
      if (r.userId == user.id && !r.done) list.arr.push_back(reminderJson(r));
    Json root = Json::object(); root.set("reminders", list);
    return jsonResponse(200, root);
  }
  if (route == "/api/reminders" && method == "POST") {
    if (!rateAllow("reminder:" + user.id, 60, 3600))
      return errorResponse(429, "Slow down a bit.");
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    std::string messageId = body.getStr("messageId");
    double seconds = 0;
    const Json* secondsField = body.find("seconds");
    const Json* minutesField = body.find("minutes");
    if (secondsField && secondsField->type == Json::Num) seconds = secondsField->num;
    else if (minutesField && minutesField->type == Json::Num)
      seconds = minutesField->num * 60;
    if (seconds < 1 || seconds > 30 * 24 * 3600)
      return errorResponse(400, "Reminder time is not valid.");
    long long repeatSec = body.getInt("repeatSec");
    if (repeatSec < 0 || repeatSec > 30LL * 24 * 3600)
      return errorResponse(400, "Repeat time is not valid.");
    std::string directText = trim(body.getStr("text"));
    if (directText.size() > 200 || hasControl(directText, true) ||
        !validUtf8(directText))
      return errorResponse(400, "Reminder text is not valid.");
    Reminder reminder;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      reminder.id = makeId("r"); reminder.userId = user.id;
      reminder.repeatSec = repeatSec;
      if (!messageId.empty()) {
        Message* msg = findMessageMutLocked(messageId);
        if (!msg || msg->deleted || !canAccessRoomLocked(user, msg->room))
          return errorResponse(404, "Message not found.");
        reminder.messageId = messageId; reminder.room = msg->room;
        reminder.text = msg->text.size() > 200 ? msg->text.substr(0, 200) : msg->text;
      } else if (!directText.empty()) {
        reminder.room = body.getStr("room");
        reminder.text = directText;
      } else {
        return errorResponse(404, "Message not found.");
      }
      reminder.fireAt = nowMs() + static_cast<long long>(seconds * 1000);
      g_db.reminders.push_back(reminder);
      saveDbLocked();
    }
    Json root = Json::object(); root.set("reminder", reminderJson(reminder));
    return jsonResponse(201, root);
  }
  if (route == "/api/scheduled" && method == "GET") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    Json list = Json::array();
    for (auto& item : g_db.scheduled)
      if (item.userId == user.id) list.arr.push_back(scheduledJson(item));
    Json root = Json::object(); root.set("scheduled", list);
    return jsonResponse(200, root);
  }
  if (parts.size() == 3 && parts[0] == "api" && parts[1] == "scheduled" &&
      method == "DELETE") {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    auto it = std::find_if(g_db.scheduled.begin(), g_db.scheduled.end(),
                           [&](const Scheduled& item) {
                             return item.id == parts[2] && item.userId == user.id;
                           });
    if (it == g_db.scheduled.end())
      return errorResponse(404, "Scheduled message not found.");
    g_db.scheduled.erase(it);
    saveDbLocked();
    return jsonResponse(200, okJson);
  }
  if (route == "/api/admin/audit" && method == "GET") {
    if (!user.admin) {
      auditDetail("admin_audit_denied", "ip=" + req.ip + " user=" + user.username);
      return errorResponse(403, "Admins only.");
    }
    Json events = Json::array();
    {
      std::lock_guard<std::mutex> lock(g_logMutex);
      for (auto& e : g_auditRing) {
        Json j = Json::object();
        j.set("ts", Json::number(static_cast<double>(e.ts)));
        j.set("event", Json::string(e.event));
        j.set("detail", Json::string(e.detail));
        events.arr.push_back(j);
      }
    }
    Json root = Json::object(); root.set("events", events);
    return jsonResponse(200, root);
  }
  if (route == "/api/search" && method == "GET") {
    std::string q = toLower(trim(query.count("q") ? query["q"] : ""));
    std::string from = toLower(trim(query.count("from") ? query["from"] : ""));
    std::string inChannel = toLower(trim(query.count("in") ? query["in"] : ""));
    std::string has = toLower(trim(query.count("has") ? query["has"] : ""));
    long long before = query.count("before")
        ? std::strtoll(query["before"].c_str(), nullptr, 10) : 0;
    long long after = query.count("after")
        ? std::strtoll(query["after"].c_str(), nullptr, 10) : 0;
    Json results = Json::array();
    if (!q.empty() || !from.empty() || !inChannel.empty() || !has.empty()) {
      if (q.size() > 100) return errorResponse(400, "Search is too long.");
      if (!has.empty() && has != "link" && has != "file" && has != "image" &&
          has != "pin")
        return errorResponse(400, "Search filter is not valid.");
      std::lock_guard<std::mutex> lock(g_dbMutex);
      std::vector<const Message*> hits;
      for (auto& m : g_db.messages) {
        if (m.deleted) continue;
        if (authorHiddenLocked(user.id, m.authorId)) continue;
        bool match = q.empty() ||
                     toLower(m.text).find(q) != std::string::npos;
        if (!match)
          for (auto& a : m.attachments)
            if (toLower(a.name).find(q) != std::string::npos) match = true;
        if (!match) continue;
        if (!from.empty()) {
          const User* author = findUserLocked(m.authorId);
          if (!author || toLower(author->username) != from) continue;
        }
        if (!inChannel.empty()) {
          const Channel* channel = findChannelLocked(m.room);
          if (!channel || toLower(channel->name) != inChannel) continue;
        }
        if (before > 0 && m.ts >= before) continue;
        if (after > 0 && m.ts <= after) continue;
        if (has == "link" &&
            toLower(m.text).find("http") == std::string::npos) continue;
        if (has == "file" && m.attachments.empty()) continue;
        if (has == "image") {
          bool anyImage = false;
          for (auto& a : m.attachments) if (a.image) anyImage = true;
          if (!anyImage) continue;
        }
        if (has == "pin" && !m.pinned) continue;
        if (!canAccessRoomLocked(user, m.room)) continue;
        hits.push_back(&m);
      }
      std::sort(hits.begin(), hits.end(),
                [](const Message* a, const Message* b) { return a->ts > b->ts; });
      if (hits.size() > 50) hits.resize(50);
      for (auto* m : hits) {
        Json decorated = decorateMessageLocked(*m, user.id);
        std::string roomName = "Direct message";
        for (auto& c : g_db.channels)
          if (c.id == m->room) roomName = "#" + c.name;
        decorated.set("roomName", Json::string(roomName));
        results.arr.push_back(decorated);
      }
    }
    Json root = Json::object(); root.set("results", results);
    return jsonResponse(200, root);
  }
  if (route == "/api/typing" && method == "POST") {
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    std::string room = body.getStr("room");
    bool allowed;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      allowed = canPostRoomLocked(user, room);
    }
    if (allowed && (loadtestOk(req.ip, req.header("x-hacko-loadtest")) ||
        rateAllow("typing:" + user.id, 60, 60))) {
      Json data = Json::object();
      data.set("room", Json::string(room));
      data.set("userId", Json::string(user.id));
      data.set("name", Json::string(user.displayName));
      broadcastToRoom("typing", data, room);
    }
    return jsonResponse(200, okJson);
  }
  if (route == "/api/read" && method == "POST") {
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    std::string room = body.getStr("room");
    bool isDm = room.rfind("dm.", 0) == 0;
    Json data = Json::object();
    bool allowed = false;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (canAccessRoomLocked(user, room)) {
        allowed = true;
        long long now = nowMs();
        g_db.reads[user.id][room] = now;
        Json ids = Json::array();
        if (isDm) {
          for (auto& m : g_db.messages) {
            if (m.room == room && m.authorId != user.id && !m.deleted &&
                !containsId(m.seenBy, user.id)) {
              m.seenBy.push_back(user.id);
              ids.arr.push_back(Json::string(m.id));
            }
          }
        }
        saveDbLocked();
        data.set("room", Json::string(room));
        data.set("userId", Json::string(user.id));
        data.set("ts", Json::number(static_cast<double>(now)));
        data.set("messageIds", ids);
      }
    }
    if (allowed) broadcastToRoom("read", data, room);
    return jsonResponse(200, okJson);
  }
  return errorResponse(404, "Not found.");
}

// Static files: exact whitelist, so traversal has nowhere to go.
static Response handleStatic(const Request& req) {
  if (req.method != "GET" && req.method != "HEAD")
    return errorResponse(405, "Method not allowed.");
  static const std::map<std::string, std::pair<std::string, std::string>> files = {
      {"/", {"index.html", "text/html; charset=utf-8"}},
      {"/index.html", {"index.html", "text/html; charset=utf-8"}},
      {"/js/api.js", {"js/api.js", "text/javascript; charset=utf-8"}},
      {"/js/state.js", {"js/state.js", "text/javascript; charset=utf-8"}},
      {"/js/render.js", {"js/render.js", "text/javascript; charset=utf-8"}},
      {"/js/messages.js", {"js/messages.js", "text/javascript; charset=utf-8"}},
      {"/js/composer.js", {"js/composer.js", "text/javascript; charset=utf-8"}},
      {"/js/modals.js", {"js/modals.js", "text/javascript; charset=utf-8"}},
      {"/js/search.js", {"js/search.js", "text/javascript; charset=utf-8"}},
      {"/js/app.js", {"js/app.js", "text/javascript; charset=utf-8"}},
      {"/js/auth.js", {"js/auth.js", "text/javascript; charset=utf-8"}},
      {"/js/panels.js", {"js/panels.js", "text/javascript; charset=utf-8"}},
      {"/js/settings.js", {"js/settings.js", "text/javascript; charset=utf-8"}},
      {"/js/call.js", {"js/call.js", "text/javascript; charset=utf-8"}},
      {"/js/slack.js", {"js/slack.js", "text/javascript; charset=utf-8"}},
      {"/css/base.css", {"css/base.css", "text/css; charset=utf-8"}},
      {"/css/layout.css", {"css/layout.css", "text/css; charset=utf-8"}},
      {"/css/messages.css", {"css/messages.css", "text/css; charset=utf-8"}},
      {"/css/modals.css", {"css/modals.css", "text/css; charset=utf-8"}},
      {"/css/panels.css", {"css/panels.css", "text/css; charset=utf-8"}},
      {"/css/slack.css", {"css/slack.css", "text/css; charset=utf-8"}},
      {"/css/themes.css", {"css/themes.css", "text/css; charset=utf-8"}},
      {"/manifest.webmanifest",
       {"manifest.webmanifest", "application/manifest+json; charset=utf-8"}},
      {"/sw.js", {"sw.js", "text/javascript; charset=utf-8"}},
      {"/icon.svg", {"icon.svg", "image/svg+xml"}},
      {"/js/memory.js", {"js/memory.js", "text/javascript; charset=utf-8"}},
      {"/css/memory.css", {"css/memory.css", "text/css; charset=utf-8"}},
      {"/reset-password", {"reset.html", "text/html; charset=utf-8"}},
      {"/reset-password.html",
       {"reset.html", "text/html; charset=utf-8"}},
      {"/js/reset.js", {"js/reset.js", "text/javascript; charset=utf-8"}},
      {"/css/reset.css", {"css/reset.css", "text/css; charset=utf-8"}},
      {"/sql", {"sql.html", "text/html; charset=utf-8"}},
      {"/sql.html", {"sql.html", "text/html; charset=utf-8"}},
      {"/js/sql.js", {"js/sql.js", "text/javascript; charset=utf-8"}},
      {"/css/sql.css", {"css/sql.css", "text/css; charset=utf-8"}}};
  auto it = files.find(req.path);
  // Invite links are /invite/<code> and org join links are
  // /join/<code>: serve the app so the signup form can read the
  // code from the URL. Logged in, the app joins instead.
  if (it == files.end() &&
      (req.path.rfind("/invite/", 0) == 0 ||
       req.path.rfind("/join/", 0) == 0)) {
    std::string code = req.path.substr(
        req.path.rfind("/invite/", 0) == 0 ? 8 : 6);
    if (!code.empty() && code.back() == '/') code.pop_back();
    bool codeOk = code.size() >= 8 && code.size() <= 200;
    for (char c : code) {
      bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_' || c == '-';
      if (!ok) codeOk = false;
    }
    if (codeOk) it = files.find("/");
  }
  if (it == files.end()) {
    if (req.path.find("..") != std::string::npos ||
        req.path.find('\\') != std::string::npos) {
      audit("traversal_blocked", req.ip, "");
      return errorResponse(403, "Forbidden.");
    }
    return errorResponse(404, "Not found.");
  }
  std::ifstream in(g_publicDir + "/" + it->second.first, std::ios::binary);
  if (!in) return errorResponse(404, "Not found.");
  std::stringstream ss;
  ss << in.rdbuf();
  Response res;
  res.status = 200;
  res.body = ss.str();
  res.contentType = it->second.second;
  // Versioned js/css can cache for a year. The page and service
  // worker stay no-cache (the default for non-api replies).
  bool versioned = req.query.find("v=") != std::string::npos &&
      (it->second.first.rfind("js/", 0) == 0 ||
       it->second.first.rfind("css/", 0) == 0);
  if (versioned) res.cacheOverride = "public, max-age=31536000, immutable";
  res.headers.push_back({"Vary", "Accept-Encoding"});
  // Gzip text files when the browser accepts it.
  std::string accept = toLower(req.header("accept-encoding"));
  bool textType = res.contentType.rfind("text/", 0) == 0 ||
      res.contentType.rfind("application/manifest+json", 0) == 0 ||
      res.contentType.rfind("image/svg+xml", 0) == 0;
  if (textType && res.body.size() > 512 &&
      accept.find("gzip") != std::string::npos) {
    z_stream zs{};
    if (deflateInit2(&zs, 6, Z_DEFLATED, 15 + 16, 8,
                     Z_DEFAULT_STRATEGY) == Z_OK) {
      std::string out(deflateBound(&zs, res.body.size()), '\0');
      zs.next_in = reinterpret_cast<Bytef*>(res.body.data());
      zs.avail_in = static_cast<uInt>(res.body.size());
      zs.next_out = reinterpret_cast<Bytef*>(out.data());
      zs.avail_out = static_cast<uInt>(out.size());
      int rc = deflate(&zs, Z_FINISH);
      size_t used = zs.total_out;
      deflateEnd(&zs);
      if (rc == Z_STREAM_END && used < res.body.size()) {
        out.resize(used);
        res.body = std::move(out);
        res.headers.push_back({"Content-Encoding", "gzip"});
      }
    }
  }
  if (it->second.first == "index.html" && !isHexToken(req.cookie("hacko_csrf"))) {
    res.headers.push_back(
        {"Set-Cookie", "hacko_csrf=" + randomHex(32) + cookieFlags(false, SESSION_SECONDS)});
  }
  return res;
}

static bool readExactWithDeadline(int fd, std::string& buf, size_t want,
                                  long long deadlineMs) {
  while (buf.size() < want) {
    if (nowMs() > deadlineMs) return false;
    char tmp[8192];
    size_t take = std::min(sizeof(tmp), want - buf.size());
    ssize_t n = recv(fd, tmp, take, 0);
    if (n > 0) { buf.append(tmp, static_cast<size_t>(n)); continue; }
    if (n < 0 && errno == EINTR) continue;
    return false;
  }
  return true;
}
// Returns false if the connection should just close. errorStatus set for a reply.
static bool readRequest(int fd, const std::string& ip, Request& req, int& errorStatus) {
  errorStatus = 0;
  req.ip = ip;
  std::string data;
  long long deadline = nowMs() + 10000;
  size_t headerEnd = std::string::npos;
  while (headerEnd == std::string::npos) {
    if (data.size() > MAX_HEADER_BYTES) { errorStatus = 431; return false; }
    if (nowMs() > deadline) return false;
    char tmp[4096];
    ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
    if (n > 0) {
      data.append(tmp, static_cast<size_t>(n));
      headerEnd = data.find("\r\n\r\n");
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    return false;
  }
  if (headerEnd > MAX_HEADER_BYTES) { errorStatus = 431; return false; }
  std::string head = data.substr(0, headerEnd);
  std::string rest = data.substr(headerEnd + 4);
  std::istringstream lines(head);
  std::string line;
  if (!std::getline(lines, line)) { errorStatus = 400; return false; }
  if (!line.empty() && line.back() == '\r') line.pop_back();
  std::istringstream requestLine(line);
  std::string target;
  if (!(requestLine >> req.method >> target >> req.version)) {
    errorStatus = 400; return false;
  }
  std::string extra;
  if (requestLine >> extra) { errorStatus = 400; return false; }
  static const char* methods[] = {"GET", "POST", "PATCH", "PUT", "DELETE", "HEAD"};
  bool methodOk = false;
  for (auto* m : methods) if (req.method == m) methodOk = true;
  if (!methodOk) { errorStatus = 405; return false; }
  if (req.version != "HTTP/1.1" && req.version != "HTTP/1.0") {
    errorStatus = 400; return false;
  }
  if (target.empty() || target[0] != '/' || target.size() > 4096) {
    errorStatus = 400; return false;
  }
  size_t q = target.find('?');
  std::string rawPath = q == std::string::npos ? target : target.substr(0, q);
  req.query = q == std::string::npos ? "" : target.substr(q + 1);
  if (!urlDecode(rawPath, req.path, false)) { errorStatus = 400; return false; }
  if (req.path.find('\\') != std::string::npos) { errorStatus = 403; return false; }

  int headerCount = 0;
  bool hasContentLength = false;
  long long contentLength = 0;
  while (std::getline(lines, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    if (++headerCount > 64 || line.size() > 8192) { errorStatus = 431; return false; }
    size_t colon = line.find(':');
    if (colon == std::string::npos) { errorStatus = 400; return false; }
    std::string name = toLower(trim(line.substr(0, colon)));
    std::string value = trim(line.substr(colon + 1));
    if (name.empty() || hasControl(value, false)) { errorStatus = 400; return false; }
    for (char c : name) {
      bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
      if (!ok) { errorStatus = 400; return false; }
    }
    if (name == "content-length") {
      if (hasContentLength) { errorStatus = 400; return false; }
      hasContentLength = true;
      if (value.empty() || value.size() > 10) { errorStatus = 400; return false; }
      for (char c : value) if (c < '0' || c > '9') { errorStatus = 400; return false; }
      contentLength = std::strtoll(value.c_str(), nullptr, 10);
      size_t bodyLimit = req.path == "/api/upload" ? MAX_UPLOAD_BODY_BYTES
          : req.path == "/api/import/slack" ? 5 * 1024 * 1024 + MAX_BODY_BYTES
                                            : MAX_BODY_BYTES;
      if (contentLength < 0 ||
          static_cast<unsigned long long>(contentLength) > bodyLimit) {
        errorStatus = 413; return false;
      }
    }
    if (name == "transfer-encoding") { errorStatus = 400; return false; }
    if (req.headers.count(name) && name != "cookie") { errorStatus = 400; return false; }
    if (name == "cookie" && req.headers.count(name))
      req.headers[name] += "; " + value;
    else
      req.headers[name] = value;
  }
  if (req.version == "HTTP/1.1" && req.header("host").empty()) {
    errorStatus = 400; return false;
  }
  std::string host = req.header("host");
  if (host.size() > 255 || hasControl(host, false) ||
      host.find(' ') != std::string::npos) {
    errorStatus = 400; return false;
  }
  // Cookies.
  std::string cookieHeader = req.header("cookie");
  size_t pos = 0;
  while (pos <= cookieHeader.size() && !cookieHeader.empty()) {
    size_t semi = cookieHeader.find(';', pos);
    std::string part = trim(cookieHeader.substr(
        pos, semi == std::string::npos ? std::string::npos : semi - pos));
    size_t eq = part.find('=');
    if (eq != std::string::npos && eq > 0) {
      std::string name = trim(part.substr(0, eq));
      std::string value = trim(part.substr(eq + 1));
      if (value.size() <= 512 && !hasControl(value, false))
        req.cookies[name] = value;
    }
    if (semi == std::string::npos) break;
    pos = semi + 1;
  }
  if (toLower(req.header("expect")) == "100-continue") {
    const char* cont = "HTTP/1.1 100 Continue\r\n\r\n";
    sendAllFd(fd, cont, false);
  }
  if (contentLength > 0) {
    req.body = rest;
    if (req.body.size() > static_cast<size_t>(contentLength))
      req.body.resize(static_cast<size_t>(contentLength));
    if (!readExactWithDeadline(fd, req.body, static_cast<size_t>(contentLength),
                               nowMs() + 10000))
      return false;
  }
  return true;
}

static void serveSse(int fd, const Request& req, const std::string& userId) {
  {
    std::lock_guard<std::mutex> lock(g_sseMutex);
    int mine = 0;
    for (auto& c : g_sseClients) if (c->userId == userId) mine++;
    int cap = 8;
    if (const char* v = std::getenv("HACKO_SSE_PER_USER"))
      cap = std::max(1, std::atoi(v));
    if (mine >= cap && !g_requestLoadtest) {
      writeResponse(fd, req,
          errorResponse(429, "Too many live streams."));
      return;
    }
  }
  auto client = std::make_shared<SseClient>();
  client->fd = fd;
  client->userId = userId;
  std::ostringstream head;
  head << "HTTP/1.1 200 OK\r\n";
  head << "Content-Type: text/event-stream\r\n";
  head << "Cache-Control: no-store\r\n";
  head << "Connection: keep-alive\r\n";
  head << "Transfer-Encoding: chunked\r\n";
  head << "X-Accel-Buffering: no\r\n";
  for (auto& h : securityHeaders(true)) {
    if (h.first == "Cache-Control") continue;
    head << h.first << ": " << h.second << "\r\n";
  }
  head << "\r\n";
  // Retry hint, hello, and a padding comment so proxy buffers
  // flush straight away instead of holding the first events.
  std::string hello = "retry: 3000\n\nevent: hello\ndata: {}\n\n:" +
      std::string(2048, ' ') + "\n\n";
  head << sseChunk(hello);
  {
    // Register before the hello goes out, holding the write lock,
    // so a message broadcast during connect is queued behind the
    // headers instead of being missed until a manual refresh.
    std::lock_guard<std::mutex> wlock(client->writeMutex);
    std::vector<SseReplay> replay;
    {
      std::lock_guard<std::mutex> lock(g_sseMutex);
      g_sseClients.push_back(client);
      long long lastId = 0;
      try { lastId = std::stoll(req.header("last-event-id")); }
      catch (...) { lastId = 0; }
      if (lastId > 0) {
        for (auto& entry : g_sseRing) {
          if (entry.id <= lastId) continue;
          if (!entry.everyone &&
              std::find(entry.onlyUsers.begin(), entry.onlyUsers.end(),
                  userId) == entry.onlyUsers.end())
            continue;
          replay.push_back(entry);
        }
      }
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    bool sent = sendAllFd(fd, head.str(), false);
    for (auto& entry : replay) {
      if (!sent) break;
      sent = sendAllFd(fd, sseChunk(entry.payload), false);
    }
    // A ring that arrived while this stream was down pops up now.
    for (auto& payload : pendingRingsFor(userId)) {
      if (!sent) break;
      sent = sendAllFd(fd, sseChunk(payload), false);
    }
    if (!sent) {
      client->dead = true;
      std::lock_guard<std::mutex> lock(g_sseMutex);
      g_sseClients.erase(
          std::remove(g_sseClients.begin(), g_sseClients.end(), client),
          g_sseClients.end());
      return;
    }
  }
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    touchLastSeenLocked(userId, false);
  }
  broadcastPresence();
  long long lastPing = nowMs();
  while (!client->dead) {
    // poll, not select: select breaks past 1024 open streams.
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    int ready = poll(&pfd, 1, 50);
    if (ready > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
      char tmp[512];
      ssize_t n = recv(fd, tmp, sizeof(tmp), MSG_DONTWAIT);
      if (n <= 0) break;
    }
    {
      // Drain the backpressure queue as the socket allows.
      std::lock_guard<std::mutex> lock(client->writeMutex);
      size_t sent = 0;
      while (sent < client->queue.size()) {
        ssize_t n = send(fd, client->queue.data() + sent,
            client->queue.size() - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) { sent += static_cast<size_t>(n); continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        client->dead = true;
        break;
      }
      client->queue.erase(0, sent);
      if (client->dead) break;
    }
    if (nowMs() - lastPing >= 15000) {
      lastPing = nowMs();
      std::lock_guard<std::mutex> lock(client->writeMutex);
      std::string ping = "event: ping\ndata: {\"ts\":" +
          std::to_string(nowMs()) + "}\n\n";
      client->queue += sseChunk(ping);
    }
  }
  client->dead = true;
  {
    std::lock_guard<std::mutex> lock(g_sseMutex);
    g_sseClients.erase(
        std::remove(g_sseClients.begin(), g_sseClients.end(), client),
        g_sseClients.end());
  }
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* u = findUserMutLocked(userId);
    if (u) u->lastSeen = nowMs();
  }
  broadcastPresence();
}

static std::atomic<int> g_connections{0};
static void handleConnection(int fd, std::string ip) {
  timeval tv{3, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  Request req;
  int errorStatus = 0;
  if (!readRequest(fd, ip, req, errorStatus)) {
    if (errorStatus != 0) {
      Request bare;
      bare.method = "GET"; bare.path = "/api/error";
      writeResponse(fd, bare, errorResponse(errorStatus, statusText(errorStatus) + "."));
    }
    close(fd);
    g_connections--;
    return;
  }
  g_requestSecure = requestSecure(req);
  g_requestIp = clientIp(req);
  g_requestLoadtest =
      loadtestOk(req.ip, req.header("x-hacko-loadtest"));
  if (req.path != "/api/health" &&
      shieldBlockedIp(clientIp(req)) && !g_requestLoadtest) {
    g_swarmBlockedHits++;
    Response blocked = errorResponse(
        429, "Too many attempts. Try again later.");
    blocked.headers.emplace_back("Retry-After", "60");
    writeResponse(fd, req, blocked);
    close(fd);
    g_connections--;
    return;
  }
  std::string routeKey = req.path;
  {
    int slashes = 0;
    for (size_t i = 0; i < routeKey.size(); i++)
      if (routeKey[i] == '/' && ++slashes == 3) {
        routeKey = routeKey.substr(0, i);
        break;
      }
  }
  if (!g_requestLoadtest &&
      (!rateAllow("ip:" + clientIp(req), 6000, 60) ||
       !rateAllow("route:" + req.method + ":" + routeKey,
                  120000, 60))) {
    writeResponse(fd, req, errorResponse(429, "Too many requests."));
    close(fd);
    g_connections--;
    return;
  }
  Response res;
  try {
    if (req.path == "/.well-known/openid-configuration" ||
        req.path.rfind("/oauth/", 0) == 0)
      res = handleOAuthProvider(req);
    else if (req.path.rfind("/scim/", 0) == 0) res = handleScim(req);
    else if (req.path.rfind("/api/", 0) == 0) res = handleApi(req);
    else res = handleStatic(req);
  } catch (const std::exception& e) {
    std::cerr << "[hacko] handler error: " << e.what() << "\n";
    res = errorResponse(500, "Server error.");
  }
  if (res.isWs) {
    serveCallRelay(fd, req, res);
  } else if (res.isSse) {
    serveSse(fd, req, res.sseUserId);
  } else {
    writeResponse(fd, req, res);
  }
  close(fd);
  g_connections--;
}

int main(int argc, char** argv) {
  std::signal(SIGPIPE, SIG_IGN);
  const char* portEnv = std::getenv("PORT");
  int port = portEnv ? std::atoi(portEnv) : 3000;
  if (argc > 1) port = std::atoi(argv[1]);
  g_listenPort = port;
  if (port < 1 || port > 65535) {
    std::cerr << "Bad port.\n";
    return 1;
  }
  if (const char* d = std::getenv("DATA_FILE")) g_dataFile = d;
  if (const char* p = std::getenv("PUBLIC_DIR")) g_publicDir = p;
  if (const char* u = std::getenv("UPLOAD_DIR")) g_uploadDir = u;
  if (const char* s = std::getenv("COOKIE_SECURE"))
    g_cookieSecure = std::string(s) == "1";
  // Fall back to public/ next to the binary when run from elsewhere.
  struct stat st;
  if (stat((g_publicDir + "/index.html").c_str(), &st) != 0) {
    char exe[4096];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n > 0) {
      exe[n] = '\0';
      std::string dir(exe);
      size_t slash = dir.rfind('/');
      if (slash != std::string::npos) {
        std::string candidate = dir.substr(0, slash) + "/public";
        if (stat((candidate + "/index.html").c_str(), &st) == 0) g_publicDir = candidate;
      }
    }
  }
  if (!loadDb()) return 1;
  loadAuditLog();
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (ensureOrgsLocked()) saveDbLocked();
    if (!oauthEnsureProviderLocked()) {
      std::cerr << "[hacko] could not set up built-in SSO.\n";
      return 1;
    }
  }
  std::thread(backgroundLoop).detach();
  startSwarmClient();
  startHackoTurn();
  std::signal(SIGTERM, stopHackoTurnSignal);
  std::signal(SIGINT, stopHackoTurnSignal);

  int serverFd = socket(AF_INET, SOCK_STREAM, 0);
  if (serverFd < 0) { std::perror("socket"); return 1; }
  int yes = 1;
  setsockopt(serverFd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  const char* hostEnv = std::getenv("HOST");
  std::string host = hostEnv ? hostEnv : "0.0.0.0";
  if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    std::cerr << "Bad HOST, use an IPv4 address.\n";
    return 1;
  }
  addr.sin_port = htons(static_cast<uint16_t>(port));
  if (bind(serverFd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    std::perror("bind");
    return 1;
  }
  if (listen(serverFd, 4096) != 0) { std::perror("listen"); return 1; }
  std::cout << "Hacko running at http://localhost:" << port << "\n";
  std::cout << "Swarm Shield protection on.\n" << std::flush;
  while (true) {
    sockaddr_in clientAddr{};
    socklen_t len = sizeof(clientAddr);
    int fd = accept(serverFd, reinterpret_cast<sockaddr*>(&clientAddr), &len);
    if (fd < 0) {
      if (errno == EINTR) continue;
      std::perror("accept");
      continue;
    }
    if (g_connections >= 65536) {
      close(fd);
      continue;
    }
    char ipBuf[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &clientAddr.sin_addr, ipBuf, sizeof(ipBuf));
    g_connections++;
    std::thread(handleConnection, fd, std::string(ipBuf)).detach();
  }
}
