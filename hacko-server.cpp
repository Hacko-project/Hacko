// Hacko server. C++17, no external libraries.
// Build: make
// Direct: g++ -O2 -std=c++17 -pthread -Wall -Wextra -o hacko-server hacko-server.cpp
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
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "src/crypto.hpp"
#include "src/json.hpp"
#include "src/store.hpp"

static const long long SESSION_SECONDS = 7LL * 24 * 3600;
static const size_t MAX_HEADER_BYTES = 16384;
static const size_t MAX_BODY_BYTES = 65536;
static const size_t MAX_MESSAGE_BYTES = 4000;
static const size_t MAX_UPLOAD_BODY_BYTES = 8 * 1024 * 1024;
static const size_t MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

std::string g_dataFile = "data-cpp.json";
static std::string g_uploadDir;
static std::string g_publicDir = "public";
static bool g_cookieSecure = false;


static std::mutex g_logMutex;
struct AuditEvent {
  long long ts = 0;
  std::string event, detail;
};
static std::deque<AuditEvent> g_auditRing;
static void audit(const std::string& event, const std::string& ip, const std::string& user) {
  std::string detail = "ip=" + ip;
  if (!user.empty()) detail += " user=" + user;
  std::lock_guard<std::mutex> lock(g_logMutex);
  std::cerr << "[hacko] " << nowSec() << " " << event << " " << detail << "\n";
  g_auditRing.push_back({nowMs(), event, detail});
  while (g_auditRing.size() > 200) g_auditRing.pop_front();
}
static void auditDetail(const std::string& event, const std::string& detail) {
  std::lock_guard<std::mutex> lock(g_logMutex);
  std::cerr << "[hacko] " << nowSec() << " " << event << " " << detail << "\n";
  g_auditRing.push_back({nowMs(), event, detail});
  while (g_auditRing.size() > 200) g_auditRing.pop_front();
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

// Rate limiting and account lockout.
struct RateState {
  std::deque<long long> hits;
  int failures = 0;
  int lockLevel = 0;
  long long lockedUntil = 0;
};
static std::mutex g_rateMutex;
static std::map<std::string, RateState> g_rate;
static bool rateAllow(const std::string& key, int limit, long long windowSec) {
  std::lock_guard<std::mutex> lock(g_rateMutex);
  RateState& st = g_rate[key];
  long long cutoff = nowSec() - windowSec;
  while (!st.hits.empty() && st.hits.front() <= cutoff) st.hits.pop_front();
  if (static_cast<int>(st.hits.size()) >= limit) return false;
  st.hits.push_back(nowSec());
  return true;
}
static bool accountLocked(const std::string& username) {
  std::lock_guard<std::mutex> lock(g_rateMutex);
  auto it = g_rate.find("acct:" + username);
  return it != g_rate.end() && it->second.lockedUntil > nowSec();
}
static void accountFailure(const std::string& username) {
  std::lock_guard<std::mutex> lock(g_rateMutex);
  RateState& st = g_rate["acct:" + username];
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
};
static std::mutex g_sseMutex;
static std::vector<std::shared_ptr<SseClient>> g_sseClients;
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
static void broadcast(const std::string& event, const Json& data,
                      const std::vector<std::string>* onlyUsers) {
  std::string payload = "event: " + event + "\ndata: " + jsonStringify(data) + "\n\n";
  std::vector<std::shared_ptr<SseClient>> clients;
  {
    std::lock_guard<std::mutex> lock(g_sseMutex);
    clients = g_sseClients;
  }
  for (auto& c : clients) {
    if (c->dead) continue;
    if (onlyUsers &&
        std::find(onlyUsers->begin(), onlyUsers->end(), c->userId) == onlyUsers->end())
      continue;
    std::lock_guard<std::mutex> wlock(c->writeMutex);
    if (!sendAllFd(c->fd, payload, true)) c->dead = true;
  }
  std::lock_guard<std::mutex> lock(g_sseMutex);
  g_sseClients.erase(
      std::remove_if(g_sseClients.begin(), g_sseClients.end(),
                     [](const std::shared_ptr<SseClient>& c) { return c->dead.load(); }),
      g_sseClients.end());
}
static void broadcastPresence() {
  Json data = Json::object();
  Json online = Json::array();
  for (auto& id : onlineUsers()) online.arr.push_back(Json::string(id));
  data.set("online", online);
  broadcast("presence", data, nullptr);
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
static bool isChannelMemberLocked(const Channel& c, const std::string& userId) {
  if (!c.membersSet && !c.isPrivate) return true;  // old/seeded public channel
  return containsId(c.members, userId);
}
static std::vector<std::string> effectiveMembersLocked(const Channel& c) {
  if (!c.membersSet && !c.isPrivate) {
    std::vector<std::string> out;
    for (auto& u : g_db.users) if (!u.bot) out.push_back(u.id);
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
    return mine && findUserLocked(other) != nullptr;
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
static Json publicUserLocked(const User& u, const std::set<std::string>& online) {
  Json j = Json::object();
  j.set("id", Json::string(u.id));
  j.set("username", Json::string(u.username));
  j.set("displayName", Json::string(u.displayName.empty() ? u.username : u.displayName));
  j.set("status", Json::string(u.status));
  j.set("bot", Json::boolean(u.bot));
  j.set("online", Json::boolean(u.bot || online.count(u.id) > 0));
  j.set("admin", Json::boolean(u.admin));
  j.set("bio", Json::string(u.bio));
  j.set("timezone", Json::string(u.timezone));
  j.set("dnd", Json::boolean(u.dnd));
  j.set("statusEmoji", Json::string(u.statusEmoji));
  j.set("avatarColor", Json::string(u.avatarColor));
  j.set("lastSeen", Json::number(static_cast<double>(u.lastSeen)));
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
      oj.set("votes", strListJson(o.votes));
      oj.set("count", Json::number(static_cast<double>(o.votes.size())));
      options.arr.push_back(oj);
    }
    poll.set("options", options);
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
        toLower(m.text).find(needle) != std::string::npos) count++;
  return count;
}
static std::string dmRoomId(const std::string& a, const std::string& b) {
  return a < b ? "dm." + a + "." + b : "dm." + b + "." + a;
}
static Json channelJsonLocked(const Channel& c, const User& user) {
  Json j = Json::object();
  j.set("id", Json::string(c.id)); j.set("name", Json::string(c.name));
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
  return j;
}
static Json stateForLocked(const User& user) {
  auto online = onlineUsers();
  Json root = Json::object();
  root.set("me", publicUserLocked(user, online));
  Json users = Json::array();
  for (auto& u : g_db.users) users.arr.push_back(publicUserLocked(u, online));
  root.set("users", users);
  Json channels = Json::array();
  for (auto& c : g_db.channels) {
    if (!canSeeChannelLocked(user, c)) continue;
    channels.arr.push_back(channelJsonLocked(c, user));
  }
  root.set("channels", channels);
  Json dmUnread = Json::object();
  for (auto& u : g_db.users) {
    if (u.id == user.id) continue;
    dmUnread.set(u.id, Json::number(
        static_cast<double>(unreadCountLocked(user, dmRoomId(user.id, u.id)))));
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
struct Response {
  int status = 200;
  std::string body;
  std::string contentType = "application/json; charset=utf-8";
  std::vector<std::pair<std::string, std::string>> headers;
  bool isSse = false;
  std::string sseUserId;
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
    case 400: return "Bad Request"; case 401: return "Unauthorized";
    case 403: return "Forbidden"; case 404: return "Not Found";
    case 405: return "Method Not Allowed"; case 409: return "Conflict";
    case 413: return "Payload Too Large"; case 415: return "Unsupported Media Type";
    case 429: return "Too Many Requests"; case 431: return "Request Header Fields Too Large";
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
             "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
             "form-action 'self'; frame-ancestors 'none'"
           : cspOverride},
      {"X-Content-Type-Options", "nosniff"},
      {"X-Frame-Options", "DENY"},
      {"Referrer-Policy", "no-referrer"},
      {"Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"},
      {"Cross-Origin-Opener-Policy", "same-origin"},
      {"Cross-Origin-Resource-Policy", "same-origin"},
      {"X-Permitted-Cross-Domain-Policies", "none"}};
  if (!cacheOverride.empty()) h.emplace_back("Cache-Control", cacheOverride);
  else if (api) h.emplace_back("Cache-Control", "no-store");
  return h;
}
static bool writeResponse(int fd, const Request& req, const Response& res) {
  bool api = req.path.rfind("/api/", 0) == 0;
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
  if (g_cookieSecure) s += "; Secure";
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
// Creates a session, returns Set-Cookie headers. Caller holds g_dbMutex.
static std::vector<std::pair<std::string, std::string>> startSessionLocked(
    const User& user) {
  std::string token = randomHex(32);
  std::string csrf = randomHex(32);
  Session s;
  s.userId = user.id;
  s.csrfHash = toHex(sha256(csrf));
  s.expires = nowSec() + SESSION_SECONDS;
  g_db.sessions[toHex(sha256(token))] = s;
  saveDbLocked();
  return {{"Set-Cookie", "hacko_session=" + token + cookieFlags(true, SESSION_SECONDS)},
          {"Set-Cookie", "hacko_csrf=" + csrf + cookieFlags(false, SESSION_SECONDS)}};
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
  return origin == "http://" + host || origin == "https://" + host;
}
static bool parseJsonBody(const Request& req, Json& out) {
  if (req.body.empty()) { out = Json::object(); return true; }
  std::string type = toLower(req.header("content-type"));
  if (type.rfind("application/json", 0) != 0) return false;
  JsonParser parser(req.body);
  return parser.parse(out) && out.type == Json::Obj;
}
static void broadcastToRoom(const std::string& event, const Json& data,
                            const std::string& room) {
  if (room.rfind("dm.", 0) == 0) {
    auto audience = dmAudience(room);
    broadcast(event, data, &audience);
    return;
  }
  std::vector<std::string> members;
  bool isPrivate = false;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    const Channel* c = findChannelLocked(room);
    if (c && c->isPrivate) {
      isPrivate = true;
      members = effectiveMembersLocked(*c);
    }
  }
  if (isPrivate) broadcast(event, data, &members);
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

static Response handleSignup(const Request& req) {
  if (!rateAllow("signup-ip:" + req.ip, 10, 3600) ||
      !rateAllow("auth-ip:" + req.ip, 30, 600)) {
    audit("signup_rate_limited", req.ip, "");
    return errorResponse(429, "Too many attempts. Try again later.");
  }
  Json body;
  if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
  std::string username = toLower(trim(body.getStr("username")));
  std::string password = body.getStr("password");
  std::string displayName = trim(body.getStr("displayName"));
  if (displayName.empty()) displayName = username;
  if (!validUsername(username))
    return errorResponse(400, "Username must be 2 to 24 characters: letters, numbers, dots, dashes or underscores.");
  if (!validPassword(password))
    return errorResponse(400, "Password must be at least 8 characters.");
  if (!validDisplayName(displayName))
    return errorResponse(400, "Display name is not valid.");
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    for (auto& u : g_db.users)
      if (u.username == username) return errorResponse(409, "That username is taken.");
  }
  std::string salt = randomBytes(16);
  std::string hash = pbkdf2Sha256(password, salt, PBKDF2_ITERATIONS, 32);
  User user;
  user.id = makeId("u"); user.username = username; user.displayName = displayName;
  user.saltHex = toHex(salt); user.hashHex = toHex(hash);
  user.iterations = PBKDF2_ITERATIONS; user.created = nowMs();
  Response res;
  Json joined = Json::object();
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    for (auto& u : g_db.users)
      if (u.username == username) return errorResponse(409, "That username is taken.");
    bool anyReal = false;
    for (auto& u : g_db.users) if (!u.bot) anyReal = true;
    user.admin = !anyReal;
    user.lastSeen = nowMs();
    g_db.users.push_back(user);
    res = jsonResponse(201, stateForLocked(user));
    res.headers = startSessionLocked(user);
    joined.set("user", publicUserLocked(user, onlineUsers()));
  }
  audit("signup", req.ip, username);
  broadcast("user_joined", joined, nullptr);
  return res;
}
static Response handleLogin(const Request& req) {
  if (!rateAllow("auth-ip:" + req.ip, 30, 600)) {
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
    const User* u = findUsernameLocked(username);
    if (u) { user = *u; found = true; }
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
    audit("login_failed", req.ip, username);
    return errorResponse(401, "Wrong username or password.");
  }
  accountSuccess(username);
  Response res;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* fresh = findUserMutLocked(user.id);
    if (!fresh) return errorResponse(401, "Wrong username or password.");
    fresh->lastSeen = nowMs();
    res = jsonResponse(200, stateForLocked(*fresh));
    res.headers = startSessionLocked(*fresh);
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
                                  "json", "log"};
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
  if (ext == "mp4") return data.size() >= 8 && data.compare(4, 4, "ftyp") == 0;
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
  if (!rateAllow("webhook-ip:" + req.ip, 120, 60) ||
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
    Message msg;
    msg.id = makeId("m"); msg.room = hook->channelId; msg.authorId = "u_hacko";
    msg.text = text; msg.ts = nowMs();
    msg.webhookName = username.empty() ? hook->name : username;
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
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      long long now = nowMs();
      bool changed = false;
      for (auto& r : g_db.reminders) {
        if (!r.done && r.fireAt <= now) {
          r.done = true;
          changed = true;
          dueReminders.push_back({r});
        }
      }
      std::vector<Scheduled> pending;
      for (auto& s : g_db.scheduled) {
        if (s.sendAt > now) { pending.push_back(s); continue; }
        changed = true;
        const User* author = findUserLocked(s.userId);
        if (!author || author->bot || !canPostRoomLocked(*author, s.room)) {
          auditDetail("scheduled_dropped", "id=" + s.id + " room=" + s.room);
          continue;
        }
        Message msg;
        msg.id = makeId("m"); msg.room = s.room; msg.authorId = s.userId;
        msg.text = s.text; msg.ts = now; msg.parentId = s.parentId;
        msg.attachments = s.attachments;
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

static Response handleApi(const Request& req) {
  const std::string& route = req.path;
  const std::string& method = req.method;
  bool stateChanging = method != "GET" && method != "HEAD";
  std::vector<std::string> parts = pathParts(route);

  if (route == "/api/signup" || route == "/api/login") {
    if (method != "POST") return errorResponse(405, "Method not allowed.");
    if (!checkOrigin(req) || !checkCsrf(req, nullptr)) {
      audit("csrf_rejected", req.ip, "");
      return errorResponse(403, "Invalid security token. Reload Hacko and try again.");
    }
    return route == "/api/signup" ? handleSignup(req) : handleLogin(req);
  }
  // Webhook posts use their own token, no session.
  if (parts.size() == 3 && parts[0] == "api" && parts[1] == "webhooks" &&
      method == "POST") {
    return handleWebhookPost(req, parts[2]);
  }

  AuthContext auth = authenticate(req);
  if (!auth.ok) return errorResponse(401, "Not logged in.");
  if (stateChanging && (!checkOrigin(req) || !checkCsrf(req, &auth))) {
    audit("csrf_rejected", req.ip, auth.user.username);
    return errorResponse(403, "Invalid security token. Reload Hacko and try again.");
  }
  const User& user = auth.user;
  auto query = parseQuery(req.query);
  Json okJson = Json::object();
  okJson.set("ok", Json::boolean(true));

  if (route == "/api/logout" && method == "POST") {
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      User* fresh = findUserMutLocked(user.id);
      if (fresh) fresh->lastSeen = nowMs();
      g_db.sessions.erase(auth.sessionHash);
      saveDbLocked();
    }
    audit("logout", req.ip, user.username);
    Response res = jsonResponse(200, okJson);
    res.headers = {{"Set-Cookie", "hacko_session=" + cookieFlags(true, 0)},
                   {"Set-Cookie", "hacko_csrf=" + cookieFlags(false, 0)}};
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
        !bodyFieldIs(body, "avatarColor", Json::Str))
      return errorResponse(400, "Profile is not valid.");
    Json eventData = Json::object();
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
      *fresh = updated;
      saveDbLocked();
      Json root = Json::object();
      root.set("me", publicUserLocked(*fresh, onlineUsers()));
      eventData.set("user", publicUserLocked(*fresh, onlineUsers()));
      res = jsonResponse(200, root);
    }
    broadcast("user_updated", eventData, nullptr);
    return res;
  }
  if (route == "/api/channels" && method == "POST") {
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
    if (!bodyFieldIs(body, "private", Json::Bool))
      return errorResponse(400, "Channel is not valid.");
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
    channel.membersSet = true;
    channel.members.push_back(user.id);
    Json eventData = Json::object();
    Response res;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      for (auto& c : g_db.channels)
        if (c.name == name) return errorResponse(409, "That channel already exists.");
      for (auto& id : memberIds) {
        const User* member = findUserLocked(id);
        if (!member || member->bot) return errorResponse(400, "Members are not valid.");
        if (!containsId(channel.members, id)) channel.members.push_back(id);
      }
      g_db.channels.push_back(channel);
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
        if (channel->createdBy != user.id && !user.admin)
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
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Channel* channel = findChannelMutLocked(channelId);
        if (!channel) return errorResponse(404, "Channel not found.");
        if (channel->isPrivate && !isChannelMemberLocked(*channel, user.id))
          return errorResponse(403, "That channel is private.");
        if (channel->archived && !isChannelMemberLocked(*channel, user.id))
          return errorResponse(403, "Channel is archived.");
        materializeMembersLocked(*channel);
        if (!containsId(channel->members, user.id)) channel->members.push_back(user.id);
        updated = *channel;
        saveDbLocked();
        Json root = Json::object();
        root.set("channel", channelJsonLocked(*channel, user));
        res = jsonResponse(200, root);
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
        materializeMembersLocked(*channel);
        channel->members.erase(
            std::remove(channel->members.begin(), channel->members.end(), user.id),
            channel->members.end());
        updated = *channel;
        saveDbLocked();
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
        if (!isChannelMemberLocked(*channel, user.id) && !user.admin)
          return errorResponse(403, "Only members can invite people.");
        const User* found = targetId.empty() ? nullptr : findUserLocked(targetId);
        if (!found && !body.getStr("username").empty())
          found = findUsernameLocked(toLower(trim(body.getStr("username"))));
        if (!found || found->bot) return errorResponse(400, "User not found.");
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
      if (!isChannelMemberLocked(*channel, user.id) && !user.admin)
        return errorResponse(403, "Only members can see webhooks.");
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
        if (!isChannelMemberLocked(*channel, user.id) && !user.admin)
          return errorResponse(403, "Only members can add webhooks.");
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
      if (it->createdBy != user.id && !user.admin)
        return errorResponse(403, "Only the webhook creator or an admin can do that.");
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
    std::string disposition = image ? "inline" : "attachment";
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
    std::vector<const Message*> msgs;
    for (auto& m : g_db.messages) {
      if (!parentId.empty()) {
        if (m.room == room && (m.id == parentId || m.parentId == parentId)) msgs.push_back(&m);
      } else if (m.room == room && m.parentId.empty()) msgs.push_back(&m);
    }
    std::sort(msgs.begin(), msgs.end(),
              [](const Message* a, const Message* b) { return a->ts < b->ts; });
    if (msgs.size() > 300) msgs.erase(msgs.begin(), msgs.end() - 300);
    Json list = Json::array();
    for (auto* m : msgs) list.arr.push_back(decorateMessageLocked(*m, user.id));
    Json root = Json::object(); root.set("messages", list);
    return jsonResponse(200, root);
  }
  if (route == "/api/messages" && method == "POST") {
    if (!rateAllow("msg:" + user.id, 120, 60))
      return errorResponse(429, "Slow down a bit.");
    Json body;
    if (!parseJsonBody(req, body)) return errorResponse(400, "Invalid request.");
    std::string room = body.getStr("room");
    std::string text = trim(body.getStr("text"));
    std::string parentId = body.getStr("parentId");
    long long sendAt = body.getInt("sendAt");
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
      if (isScheduled) {
        scheduled.id = makeId("s"); scheduled.userId = user.id;
        scheduled.room = room; scheduled.text = text;
        scheduled.parentId = msg.parentId; scheduled.sendAt = sendAt;
        scheduled.attachments = attachments;
        g_db.scheduled.push_back(scheduled);
        saveDbLocked();
      } else {
        g_db.messages.push_back(msg);
        g_db.reads[user.id][room] = msg.ts;
        saveDbLocked();
        decorated = decorateMessageLocked(g_db.messages.back(), user.id);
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
    if (hasParent) {
      Json parentData = Json::object(); parentData.set("message", parentDecorated);
      broadcastToRoom("message_update", parentData, room);
    }
    Json root = Json::object(); root.set("message", decorated);
    return jsonResponse(201, root);
  }
  if (route == "/api/polls" && method == "POST") {
    if (!rateAllow("msg:" + user.id, 120, 60))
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
      g_db.messages.push_back(msg);
      g_db.reads[user.id][room] = msg.ts;
      saveDbLocked();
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
    const Json* optionField = body.find("option");
    if (!optionField || optionField->type != Json::Num)
      return errorResponse(400, "Option is not valid.");
    long long optionIndex = static_cast<long long>(optionField->num);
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
      if (optionIndex < 0 ||
          optionIndex >= static_cast<long long>(msg->pollOptions.size()))
        return errorResponse(400, "Option is not valid.");
      for (auto& option : msg->pollOptions)
        option.votes.erase(
            std::remove(option.votes.begin(), option.votes.end(), user.id),
            option.votes.end());
      msg->pollOptions[static_cast<size_t>(optionIndex)].votes.push_back(user.id);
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
      if (!rateAllow("msg:" + user.id, 120, 60))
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
        auto& list = msg->reactions[emoji];
        auto it = std::find(list.begin(), list.end(), user.id);
        if (it != list.end()) list.erase(it); else list.push_back(user.id);
        if (list.empty()) msg->reactions.erase(emoji);
      } else if (sub.empty() && method == "PATCH") {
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
        msg->text = text;
        msg->edited = true;
        msg->deleted = false;
      } else if (sub.empty() && method == "DELETE") {
        if (msg->authorId != user.id && !user.admin)
          return errorResponse(403, "You can only delete your own messages.");
        adminDelete = msg->authorId != user.id;
        msg->deleted = true;
        msg->text.clear();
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
    Reminder reminder;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      Message* msg = findMessageMutLocked(messageId);
      if (!msg || msg->deleted || !canAccessRoomLocked(user, msg->room))
        return errorResponse(404, "Message not found.");
      reminder.id = makeId("r"); reminder.userId = user.id;
      reminder.messageId = messageId; reminder.room = msg->room;
      reminder.text = msg->text.size() > 200 ? msg->text.substr(0, 200) : msg->text;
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
    Json results = Json::array();
    if (!q.empty()) {
      if (q.size() > 100) return errorResponse(400, "Search is too long.");
      std::lock_guard<std::mutex> lock(g_dbMutex);
      std::vector<const Message*> hits;
      for (auto& m : g_db.messages) {
        if (m.deleted) continue;
        bool match = toLower(m.text).find(q) != std::string::npos;
        if (!match)
          for (auto& a : m.attachments)
            if (toLower(a.name).find(q) != std::string::npos) match = true;
        if (!match) continue;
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
    if (allowed && rateAllow("typing:" + user.id, 60, 60)) {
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
      {"/css/base.css", {"css/base.css", "text/css; charset=utf-8"}},
      {"/css/layout.css", {"css/layout.css", "text/css; charset=utf-8"}},
      {"/css/messages.css", {"css/messages.css", "text/css; charset=utf-8"}},
      {"/css/modals.css", {"css/modals.css", "text/css; charset=utf-8"}}};
  auto it = files.find(req.path);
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
  static const char* methods[] = {"GET", "POST", "PATCH", "DELETE", "HEAD"};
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
  auto client = std::make_shared<SseClient>();
  client->fd = fd;
  client->userId = userId;
  std::ostringstream head;
  head << "HTTP/1.1 200 OK\r\n";
  head << "Content-Type: text/event-stream\r\n";
  head << "Cache-Control: no-store\r\n";
  head << "Connection: keep-alive\r\n";
  head << "X-Accel-Buffering: no\r\n";
  for (auto& h : securityHeaders(true)) {
    if (h.first == "Cache-Control") continue;
    head << h.first << ": " << h.second << "\r\n";
  }
  head << "\r\n";
  head << "event: hello\ndata: {}\n\n";
  {
    std::lock_guard<std::mutex> lock(client->writeMutex);
    if (!sendAllFd(fd, head.str(), false)) return;
  }
  {
    std::lock_guard<std::mutex> lock(g_sseMutex);
    g_sseClients.push_back(client);
  }
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    touchLastSeenLocked(userId, false);
  }
  broadcastPresence();
  long long lastPing = nowMs();
  while (!client->dead) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    timeval tv{1, 0};
    int ready = select(fd + 1, &rfds, nullptr, nullptr, &tv);
    if (ready > 0 && FD_ISSET(fd, &rfds)) {
      char tmp[512];
      ssize_t n = recv(fd, tmp, sizeof(tmp), MSG_DONTWAIT);
      if (n <= 0) break;
    }
    if (nowMs() - lastPing >= 25000) {
      lastPing = nowMs();
      std::lock_guard<std::mutex> lock(client->writeMutex);
      if (!sendAllFd(fd, ": ping\n\n", true)) break;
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
    if (u) {
      u->lastSeen = nowMs();
      saveDbLocked();
    }
  }
  broadcastPresence();
  (void)req;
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
  if (!rateAllow("general-ip:" + ip, 900, 60)) {
    writeResponse(fd, req, errorResponse(429, "Too many requests."));
    close(fd);
    g_connections--;
    return;
  }
  Response res;
  try {
    if (req.path.rfind("/api/", 0) == 0) res = handleApi(req);
    else res = handleStatic(req);
  } catch (const std::exception& e) {
    std::cerr << "[hacko] handler error: " << e.what() << "\n";
    res = errorResponse(500, "Server error.");
  }
  if (res.isSse) {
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
  std::thread(backgroundLoop).detach();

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
  if (listen(serverFd, 128) != 0) { std::perror("listen"); return 1; }
  std::cout << "Hacko running at http://localhost:" << port << "\n" << std::flush;
  while (true) {
    sockaddr_in clientAddr{};
    socklen_t len = sizeof(clientAddr);
    int fd = accept(serverFd, reinterpret_cast<sockaddr*>(&clientAddr), &len);
    if (fd < 0) {
      if (errno == EINTR) continue;
      std::perror("accept");
      continue;
    }
    if (g_connections >= 128) {
      close(fd);
      continue;
    }
    char ipBuf[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &clientAddr.sin_addr, ipBuf, sizeof(ipBuf));
    g_connections++;
    std::thread(handleConnection, fd, std::string(ipBuf)).detach();
  }
}
