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
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <netdb.h>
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
#include "src/features.hpp"
#include "src/httpclient.hpp"
#include "src/oidc.hpp"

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


static std::mutex g_logMutex;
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
static int rateRemaining(const std::string& key, int limit, long long windowSec) {
  std::lock_guard<std::mutex> lock(g_rateMutex);
  auto it = g_rate.find(key);
  if (it == g_rate.end()) return limit;
  long long cutoff = nowSec() - windowSec;
  int used = 0;
  for (auto t : it->second.hits) if (t > cutoff) used++;
  return std::max(0, limit - used);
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
static bool isGuestLocked(const std::string& userId) {
  const User* u = findUserLocked(userId);
  return u && u->role == "guest";
}
static bool isChannelMemberLocked(const Channel& c, const std::string& userId) {
  // Guests only count as members when they are on the explicit list.
  if (!c.membersSet && !c.isPrivate && !isGuestLocked(userId))
    return true;  // old/seeded public channel
  return containsId(c.members, userId);
}
static std::vector<std::string> effectiveMembersLocked(const Channel& c) {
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
      "accessibility_setting", "api_token", "personal_note", "search_preset"};
  static const char* channelKinds[] = {
      "canvas_doc", "list_board", "list_item", "huddle_note", "workflow",
      "clip", "file_comment", "file_version", "file_share", "message_report",
      "join_request", "external_invite", "channel_manager", "shared_channel",
      "channel_permission", "posting_permission", "retention_policy",
      "file_retention", "moderation_rule", "dlp_rule"};
  static const char* workspaceKinds[] = {
      "user_group", "bot_app", "outgoing_webhook", "canvas_template",
      "list_template", "workflow_template", "channel_template",
      "custom_profile_field", "org_chart", "guest_access"};
  static const char* adminKinds[] = {
      "role_permission", "sso_config", "scim_config", "ekm_config",
      "compliance_export", "domain_setting", "session_policy",
      "password_policy", "ip_allowlist", "audit_saved_filter",
      "data_retention", "invite_approval"};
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
      "external_invite", "channel_manager", "shared_channel",
      "channel_permission", "posting_permission", "retention_policy",
      "file_retention", "moderation_rule", "dlp_rule"};
  return extraKindIn(kind, kinds, sizeof(kinds) / sizeof(kinds[0]));
}
// Channel kinds allowed in a DM room.
static bool extraDmKind(const std::string& kind) {
  static const char* kinds[] = {"canvas_doc", "list_board", "list_item",
                                "huddle_note", "clip", "workflow",
                                "file_comment"};
  return extraKindIn(kind, kinds, sizeof(kinds) / sizeof(kinds[0]));
}
// Workspace kinds needing more than a plain member to write.
// Returns 2 for mod and above, 3 for admin and above, 0 for any member.
static int extraWorkspaceWriteLevel(const std::string& kind) {
  if (kind == "user_group") return 2;
  static const char* adminKinds[] = {"bot_app", "outgoing_webhook",
      "custom_profile_field", "org_chart", "guest_access"};
  if (extraKindIn(kind, adminKinds, sizeof(adminKinds) / sizeof(adminKinds[0])))
    return 3;
  return 0;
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
static Json extraJson(const Extra& extra) {
  Json data;
  extraData(extra, data);
  // Token hashes never leave the server.
  jsonRemoveKey(data, "token");
  jsonRemoveKey(data, "tokenHash");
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
  if (scope == 1) return extra.ownerId == user.id;
  if (scope == 4) return isAdminOrAbove(user);
  if (scope == 3) return true;
  if (scope == 2) {
    if (extra.kind == "join_request" || extra.kind == "message_report")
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
  if (scope == 1) return true;
  if (scope == 4) {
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
    return true;
  }
  const Channel* channel = findChannelLocked(room);
  if (!channel) {
    status = 404;
    error = "Channel not found.";
    return false;
  }
  if (kind == "join_request") return true;  // even private, not a member
  if (extraRestrictedChannelKind(kind)) {
    if (isModOrAbove(user) || channel->createdBy == user.id) return true;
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
static bool canModifyExtraLocked(const User& user, const Extra& extra) {
  int scope = extraScope(extra.kind);
  if (scope == 1) return extra.ownerId == user.id;
  if (scope == 4) return isAdminOrAbove(user);
  if (scope == 3) {
    int level = extraWorkspaceWriteLevel(extra.kind);
    if (level == 3) return isAdminOrAbove(user);
    if (level == 2) return isModOrAbove(user);
    return extra.ownerId == user.id || isAdminOrAbove(user);
  }
  if (scope == 2) {
    if (extraRestrictedChannelKind(extra.kind)) {
      const Channel* channel = findChannelLocked(extra.room);
      return isModOrAbove(user) ||
             (channel && channel->createdBy == user.id);
    }
    if (extra.kind == "join_request" || extra.kind == "message_report")
      return extra.ownerId == user.id || isModOrAbove(user);
    if (extra.kind == "canvas_doc" || extra.kind == "list_board" ||
        extra.kind == "list_item" || extra.kind == "huddle_note")
      return isJoinedRoomLocked(user, extra.room);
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
  j.set("admin", Json::boolean(u.admin));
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
static Json workspaceJsonLocked() {
  Json j = Json::object();
  j.set("name", Json::string(g_db.workspaceName));
  j.set("icon", Json::string(g_db.workspaceIcon));
  j.set("welcomeMessage", Json::string(g_db.workspaceWelcome));
  return j;
}
static Json stateForLocked(const User& user) {
  auto online = onlineUsers();
  Json root = Json::object();
  root.set("me", publicUserLocked(user, online, user.id));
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
  bool restricted = false;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    const Channel* c = findChannelLocked(room);
    if (c && c->isPrivate) {
      restricted = true;
      members = effectiveMembersLocked(*c);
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
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!userIdByUsernameIndexLocked(username).empty())
      return errorResponse(409, "That username is taken.");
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
    g_db.users.push_back(user);
    if (!g_db.workspaceWelcome.empty()) {
      std::string dm = dmRoomId("u_hacko", user.id);
      botMessageLocked(dm, g_db.workspaceWelcome);
    }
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
  if (user.totpEnabled) {
    std::string secret;
    bool secretOk = decryptField(user.totpSecretEnc, secret);
    std::string code = body.getStr("totp");
    if (code.empty()) code = body.getStr("code");
    if (!secretOk || !totpVerify(secret, code, nowSec())) {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      recordLoginLocked(user.id, username, req.ip, false);
      saveDbLocked();
      return errorResponse(401, "Enter your 2FA code.");
    }
  }
  accountSuccess(username);
  Response res;
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* fresh = findUserMutLocked(user.id);
    if (!fresh) return errorResponse(401, "Wrong username or password.");
    fresh->lastSeen = nowMs();
    recordLoginLocked(fresh->id, username, req.ip, true);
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
struct OidcConfig {
  bool enabled = true;
  // builtin: Hacko is its own provider, on by default with no config.
  // external: an outside provider set by an admin. off: no SSO button.
  std::string mode = "builtin";
  bool configured = false;
  std::string issuer, clientId, clientSecret, redirectUri, providerName;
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
  if (url.scheme == "http" && !oidcAllowHttp())
    return "Issuer URL must use https.";
  if (url.scheme != "https" && url.scheme != "http")
    return "Issuer URL must use https.";
  return "";
}
static bool oidcEndpointOk(const std::string& endpoint) {
  hc::Url url;
  if (!hc::parseUrl(endpoint, url)) return false;
  if (url.scheme == "https") return true;
  return url.scheme == "http" && oidcAllowHttp();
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
  std::string scheme = "http";
  if (g_cookieSecure ||
      toLower(req.header("x-forwarded-proto")) == "https")
    scheme = "https";
  return scheme + "://" + req.header("host") + "/api/auth/oidc/callback";
}
static std::string oidcCookie(const std::string& name,
                              const std::string& value, long long maxAge) {
  std::string cookie = name + "=" + value +
      "; Path=/api/auth/oidc; SameSite=Lax; HttpOnly; Max-Age=" +
      std::to_string(maxAge);
  if (g_cookieSecure) cookie += "; Secure";
  return cookie;
}
static Response oidcFail(const Request& req, int status,
                         const std::string& message) {
  // Browser navigations land back on the login page with a flag. API
  // callers and tests get plain JSON.
  if (req.header("accept").find("text/html") != std::string::npos) {
    Response res;
    res.status = 302;
    res.contentType = "text/plain; charset=utf-8";
    res.headers.push_back({"Location", "/?sso_error=1"});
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
  const char* configured = std::getenv("HACKO_PUBLIC_URL");
  if (!configured || !*configured)
    configured = std::getenv("HACKO_ISSUER_URL");
  if (configured && *configured) {
    std::string issuer = trim(configured);
    while (issuer.size() > 8 && issuer.back() == '/') issuer.pop_back();
    hc::Url url;
    if (hc::parseUrl(issuer, url)) return issuer;
  }
  std::string scheme = "http";
  std::string forwarded = toLower(trim(req.header("x-forwarded-proto")));
  size_t comma = forwarded.find(',');
  if (comma != std::string::npos) forwarded = trim(forwarded.substr(0, comma));
  if (g_cookieSecure || forwarded == "https") scheme = "https";
  std::string host = trim(req.header("host"));
  if (host.empty()) host = "localhost:3000";
  return scheme + "://" + host;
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
         scope == "offline_access";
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
  client.scopes = {"openid", "profile", "email", "offline_access"};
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
    client.scopes = {"openid", "profile", "email", "offline_access"};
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
  if (containsId(scopes, "profile")) {
    claims.set("preferred_username", Json::string(user.username));
    claims.set("name", Json::string(
        user.displayName.empty() ? user.username : user.displayName));
    claims.set("picture", Json());
  }
  if (containsId(scopes, "email")) {
    claims.set("email", Json::string(user.email));
    claims.set("email_verified", Json::boolean(!user.email.empty()));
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

  out.refreshToken = "hacko_rt_" + b64UrlEncode(randomBytes(32));
  Json accessData = Json::object();
  accessData.set("tokenHash",
      Json::string(toHex(sha256(out.accessToken))));
  accessData.set("jti", Json::string(jti));
  accessData.set("clientId", Json::string(client.id));
  accessData.set("userId", Json::string(user.id));
  accessData.set("scope", Json::string(oauthJoinScopes(scopes)));
  accessData.set("familyId", Json::string(family));
  accessData.set("expires",
      Json::number(static_cast<double>(now + OAUTH_ACCESS_SECONDS)));
  accessData.set("revoked", Json::boolean(false));
  accessData.set("created", Json::number(static_cast<double>(nowMs())));
  oauthPutExtraLocked("oauth_access", user.id,
                      toHex(sha256(out.accessToken)), accessData);

  Json refreshData = Json::object();
  refreshData.set("tokenHash",
      Json::string(toHex(sha256(out.refreshToken))));
  refreshData.set("clientId", Json::string(client.id));
  refreshData.set("userId", Json::string(user.id));
  refreshData.set("scope", Json::string(oauthJoinScopes(scopes)));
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
                                 const std::string& redirectUri) {
  if (client.builtin)
    return redirectUri == issuer + "/api/auth/oidc/callback";
  return containsId(client.redirectUris, redirectUri);
}
// Returns "" when valid. redirectSafe says errors may go back to the
// client redirect URI. Caller holds g_dbMutex.
static std::string oauthValidateAuthorizeLocked(
    const OAuthAuthorizeParams& params, const std::string& issuer,
    OAuthClient& client, bool& redirectSafe, std::string& errorCode) {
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
      !oauthRedirectAllowed(client, issuer, params.redirectUri)) {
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
static Response oauthHtmlPage(int status, const std::string& title,
                              const std::string& body,
                              const std::string& csp) {
  Response res;
  res.status = status;
  res.contentType = "text/html; charset=utf-8";
  res.cspOverride = csp;
  res.cacheOverride = "no-store";
  res.body =
      "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      "<title>" + htmlEscape(title) + " - Hacko SSO</title><style>"
      "*{box-sizing:border-box}body{margin:0;font-family:Arial,Helvetica,"
      "sans-serif;background:#f4f4f5;color:#18181b;display:flex;"
      "min-height:100vh;align-items:center;justify-content:center;padding:20px}"
      "main{background:#fff;border:1px solid #d4d4d8;border-radius:8px;"
      "max-width:420px;width:100%;padding:28px}h1{font-size:24px;margin:0 0 8px}"
      "p{color:#52525b;line-height:1.45}label{display:block;font-weight:bold;"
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
      ".scopes{background:#161618;border-color:#3f3f46}}"
      "</style></head><body><main>" + body + "</main></body></html>";
  return res;
}
static std::string oauthScopeText(const std::vector<std::string>& scopes) {
  std::string out;
  for (auto& scope : scopes) {
    std::string text = scope;
    if (scope == "openid") text = "Sign you in";
    else if (scope == "profile") text = "Your name and username";
    else if (scope == "email") text = "Your email address";
    else if (scope == "offline_access") text = "Stay signed in";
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
      "Create account</button></div></form>";
  Response page = oauthHtmlPage(status, "Sign in", body,
                                oauthPageCsp(params));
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
                                oauthPageCsp(params));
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
  audit("oauth_code_issued", req.ip, user.username);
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
    if (!rateAllow("signup-ip:" + req.ip, 10, 3600) ||
        !rateAllow("auth-ip:" + req.ip, 30, 600)) {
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
      bool anyReal = false;
      for (auto& candidate : g_db.users)
        if (!candidate.bot) anyReal = true;
      fresh.role = anyReal ? "member" : "owner";
      syncAdminFlag(fresh);
      g_db.users.push_back(fresh);
      if (!g_db.workspaceWelcome.empty())
        botMessageLocked(dmRoomId("u_hacko", fresh.id),
                         g_db.workspaceWelcome);
      recordLoginLocked(fresh.id, username, req.ip, true);
      sessionHeaders = startSessionLocked(fresh);
      joined.set("user", publicUserLocked(fresh, onlineUsers()));
      user = fresh;
    }
    audit("oauth_signup", req.ip, username);
    broadcast("user_joined", joined, nullptr);
    return true;
  }
  if (!rateAllow("auth-ip:" + req.ip, 30, 600)) {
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
    recordLoginLocked(found ? user.id : "", username, req.ip, false);
    saveDbLocked();
    audit("oauth_login_failed", req.ip, username);
    error = "Wrong username or password.";
    return false;
  }
  if (user.banned) {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    recordLoginLocked(user.id, username, req.ip, false);
    saveDbLocked();
    error = "This account is deactivated.";
    status = 403;
    return false;
  }
  if (user.totpEnabled) {
    std::string secret;
    bool secretOk = decryptField(user.totpSecretEnc, secret);
    std::string code = oauthFormValue(form, "totp");
    if (!secretOk || !totpVerify(secret, code, nowSec())) {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      recordLoginLocked(user.id, username, req.ip, false);
      saveDbLocked();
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
    recordLoginLocked(fresh->id, username, req.ip, true);
    sessionHeaders = startSessionLocked(*fresh);
    user = *fresh;
  }
  audit("oauth_login", req.ip, username);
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
  if (!oauthIssueTokensLocked(issuer, client, result.user, result.scopes,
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
  if (!oauthIssueTokensLocked(issuer, client, result.user, scopes, "",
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
  if (!rateAllow("oauth-ip:" + req.ip, 300, 600))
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
        {"openid", "profile", "email", "offline_access"}));
    root.set("claims_supported", oauthStrArray(
        {"sub", "preferred_username", "name", "email",
         "email_verified", "picture", "auth_time", "nonce", "at_hash"}));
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
    res.headers.push_back({"Cache-Control", "public, max-age=300"});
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
        error = oauthValidateAuthorizeLocked(params, issuer, client,
                                             redirectSafe, errorCode);
      }
      if (!error.empty()) {
        auditDetail("oauth_authorize_rejected",
                    "ip=" + req.ip + " client=" + params.clientId);
        if (redirectSafe) {
          std::vector<std::pair<std::string, std::string>> fields = {
              {"error", errorCode}, {"error_description", error}};
          if (!params.state.empty())
            fields.push_back({"state", params.state});
          return oauthRedirectResponse(
              oauthRedirectWith(params.redirectUri, fields));
        }
        OAuthAuthorizeParams empty;
        return oauthHtmlPage(400, "Sign in failed",
            "<h1>Sign in failed</h1><p class=\"error\">" +
            htmlEscape(error) + "</p>", oauthPageCsp(empty));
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
        error = oauthValidateAuthorizeLocked(params, issuer, client,
                                             redirectSafe, errorCode);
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
        return oauthHtmlPage(400, "Sign in failed",
            "<h1>Sign in failed</h1><p class=\"error\">" +
            htmlEscape(error) + "</p>", oauthPageCsp(empty));
      }
      std::string action = oauthFormValue(form, "action");
      AuthContext auth = authenticate(req);
      if (action == "login" || action == "signup") {
        if (!oauthCheckFormCsrf(req, form, nullptr)) {
          audit("oauth_csrf_rejected", req.ip, "");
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
          audit("oauth_csrf_rejected", req.ip, auth.user.username);
          return oauthHtmlPage(403, "Sign in failed",
              "<h1>Sign in failed</h1><p class=\"error\">Invalid "
              "security token. Reload and try again.</p>",
              oauthPageCsp(params));
        }
        if (action == "deny") {
          audit("oauth_consent_denied", req.ip, auth.user.username);
          std::vector<std::pair<std::string, std::string>> fields = {
              {"error", "access_denied"},
              {"error_description", "The user denied access."}};
          if (!params.state.empty())
            fields.push_back({"state", params.state});
          return oauthRedirectResponse(
              oauthRedirectWith(params.redirectUri, fields));
        }
        auditDetail("oauth_consent_granted",
                    "ip=" + req.ip + " user=" + auth.user.username +
                    " client=" + client.id);
        return oauthIssueCodeRedirect(req, params, client, auth.user,
                                      nowSec());
      }
      return oauthError(400, "invalid_request", "Action is not valid.");
    }
    return oauthError(405, "invalid_request", "Method not allowed.");
  }

  if (route == "/oauth/token") {
    if (req.method != "POST")
      return oauthError(405, "invalid_request", "Method not allowed.");
    if (!rateAllow("oauth-token-ip:" + req.ip, 120, 600))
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
                    "ip=" + req.ip + " client=" +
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
                  "ip=" + req.ip + " client=" + client.id +
                  " grant=" + grant);
      return oauthError(result.status, result.error,
                        result.description);
    }
    auditDetail(grant == "refresh_token" ? "oauth_token_refreshed"
                                         : "oauth_token_issued",
                "ip=" + req.ip + " user=" + result.user.username +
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
          root.set("iss", Json::string(issuer));
          root.set("aud", Json::string(issuer + "/oauth/userinfo"));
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
                    "ip=" + req.ip + " client=" + client.id);
      } else if (oauthExtraDataLocked("oauth_access", hash, data) &&
                 data.getStr("clientId") == client.id) {
        data.set("revoked", Json::boolean(true));
        oauthPutExtraLocked("oauth_access", data.getStr("userId"),
                            hash, data);
        auditDetail("oauth_access_revoked",
                    "ip=" + req.ip + " client=" + client.id);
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
    }
    bool redirectOk = postLogout.empty() ||
        postLogout == issuer || postLogout == issuer + "/";
    if (!redirectOk && !clientId.empty()) {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      OAuthClient client;
      if (oauthLoadClientLocked(clientId, client))
        redirectOk = oauthRedirectAllowed(client, issuer, postLogout) ||
            containsId(client.redirectUris, postLogout);
    }
    if (!redirectOk)
      return oauthError(400, "invalid_request",
                        "Post logout redirect URI does not match.");
    AuthContext auth = authenticate(req);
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
        !oauthCheckFormCsrf(req, values, &auth))
      return oauthError(403, "invalid_request",
                        "Invalid security token.");
    std::string refreshToken = oauthFormValue(values, "refresh_token");
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (auth.ok) g_db.sessions.erase(auth.sessionHash);
      if (!refreshToken.empty() && refreshToken.size() <= 8192) {
        Json data;
        std::string hash = toHex(sha256(refreshToken));
        if (oauthExtraDataLocked("oauth_refresh", hash, data))
          oauthRevokeFamilyLocked(data.getStr("familyId"));
      }
      saveDbLocked();
    }
    audit("oauth_end_session", req.ip,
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
  if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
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
    return errorResponse(405, "Method not allowed.");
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
  if (!rateAllow("oidc-ip:" + req.ip, 60, 600))
    return errorResponse(429, "Too many attempts. Try again later.");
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
    OidcDiscovery discovery;
    std::string error;
    if (builtin) {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      if (!oauthEnsureProviderLocked())
        return oidcFail(req, 500, "SSO is not available.");
      discovery.issuer = oauthIssuer(req);
      discovery.authorizationEndpoint =
          discovery.issuer + "/oauth/authorize";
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
    std::string location = discovery.authorizationEndpoint;
    location += location.find('?') == std::string::npos ? "?" : "&";
    location += formEncode({
        {"response_type", "code"},
        {"client_id", builtin ? std::string(OAUTH_BUILTIN_CLIENT)
                              : config.clientId},
        {"redirect_uri", redirectUri},
        {"scope", "openid email profile offline_access"},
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
    audit("oidc_start", req.ip, "");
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
      audit("oidc_state_mismatch", req.ip, "");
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
        audit("oauth_builtin_token_rejected", req.ip, "");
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
        audit("oauth_builtin_verify_failed", req.ip, "");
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
      audit("oidc_token_failed", req.ip, "");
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
      audit("oidc_verify_failed", req.ip, "");
      return oidcFail(req, 401, verifyError);
    }
    }
    std::string sub = claims.getStr("sub");
    std::string email = trim(claims.getStr("email"));
    if (!validEmail(email) || email.empty()) email.clear();
    const Json* emailVerified = claims.find("email_verified");
    bool emailUnverified = emailVerified &&
        emailVerified->type == Json::Bool && !emailVerified->b;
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
      if (!user && !email.empty() && !emailUnverified) {
        for (auto& candidate : g_db.users) {
          if (candidate.bot || candidate.email.empty()) continue;
          if (toLower(candidate.email) == toLower(email)) {
            user = &candidate;
            break;
          }
        }
      }
      if (user && user->bot) user = nullptr;
      if (user && user->banned)
        return oidcFail(req, 403, "This account is deactivated.");
      if (!user) {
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
      recordLoginLocked(user->id, user->username, req.ip, true);
      usernameForAudit = user->username;
      res.headers = startSessionLocked(*user);
    }
    res.headers.push_back({"Location", "/"});
    for (const char* name : {"hacko_oidc_state", "hacko_oidc_nonce",
                             "hacko_oidc_verifier", "hacko_oidc_redirect"})
      res.headers.push_back({"Set-Cookie", oidcCookie(name, "", 0)});
    audit(createdUser ? "oidc_signup" : "oidc_login", req.ip,
          usernameForAudit);
    if (createdUser) broadcast("user_joined", joined, nullptr);
    return res;
  }
  return errorResponse(404, "Not found.");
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
    if (!active && user.role == "owner")
      return "The owner cannot be deactivated.";
    user.banned = !active;
    if (!active) {
      for (auto it = g_db.sessions.begin(); it != g_db.sessions.end();)
        it = it->second.userId == user.id ? g_db.sessions.erase(it)
                                          : std::next(it);
    }
  }
  const Json* passwordField = body.find("password");
  if (passwordField && passwordField->type == Json::Str &&
      !passwordField->str.empty()) {
    if (!validPassword(passwordField->str))
      return "Password must be at least 8 characters.";
    std::string salt = randomBytes(16);
    user.saltHex = toHex(salt);
    user.hashHex = toHex(pbkdf2Sha256(passwordField->str, salt,
                                      PBKDF2_ITERATIONS, 32));
    user.iterations = PBKDF2_ITERATIONS;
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
  if (!rateAllow("scim-ip:" + req.ip, 600, 60))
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
        if (user->role == "owner")
          return scimError(400, "The owner cannot be deleted.");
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
          bool channelPolicy = extra.kind == "retention_policy";
          bool filePolicy = extra.kind == "file_retention";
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
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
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
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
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
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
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
    cfg.set("startUrl", Json::string("/api/auth/oidc/start"));
    cfg.set("callbackPath", Json::string("/api/auth/oidc/callback"));
    cfg.set("callbackUrl", Json::string(oidcRedirectUri(req, config)));
    Json root = Json::object();
    root.set("config", cfg);
    root.set("oidc", cfg);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/admin/oidc" &&
      (method == "PUT" || method == "PATCH" || method == "POST")) {
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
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
          (redirect.scheme == "http" && !oidcAllowHttp()))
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
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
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
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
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
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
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
    std::string password = body.getStr("password");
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
      for (auto it = g_db.sessions.begin(); it != g_db.sessions.end();) {
        if (it->second.userId == user.id && it->first != auth.sessionHash)
          it = g_db.sessions.erase(it);
        else ++it;
      }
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
    std::string secret = base32Encode(randomBytes(20));
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      User* fresh = findUserMutLocked(user.id);
      if (!fresh) return featErr(out, 401, "Not logged in.");
      fresh->totpSecretEnc = encryptField(secret);
      fresh->totpEnabled = false;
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
    if (!fresh || fresh->totpSecretEnc.empty())
      return featErr(out, 400, "Set up 2FA first.");
    std::string secret;
    if (!decryptField(fresh->totpSecretEnc, secret) ||
        !totpVerify(secret, code, nowSec()))
      return featErr(out, 400, "That code is not right.");
    fresh->totpEnabled = true;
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
      if (!msg || !canAccessRoomLocked(user, msg->room))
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
      if (c.isPrivate) continue;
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
      std::lock_guard<std::mutex> lock(g_dbMutex);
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
    target->banned = banned;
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
    if (role == "owner" && user.role != "owner")
      return featErr(out, 403, "Only the owner can make another owner.");
    std::lock_guard<std::mutex> lock(g_dbMutex);
    User* target = findUserMutLocked(targetId);
    if (!target || target->bot) return featErr(out, 400, "User not found.");
    if (target->role == "owner" && user.role != "owner")
      return featErr(out, 403, "Only the owner can change the owner role.");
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
    if (!isAdminOrAbove(user)) return featErr(out, 403, "Admins only.");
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
  if (route == "/api/invites" && method == "POST") {
    if (!rateAllow("invite:" + user.id, 60, 3600))
      return featErr(out, 429, "Slow down a bit.");
    std::string channelId = body.getStr("channelId");
    long long maxUses = body.getInt("maxUses");
    double expiresHours = 0;
    const Json* field = body.find("expiresHours");
    if (field && field->type == Json::Num) expiresHours = field->num;
    if (maxUses < 0 || maxUses > 10000 || expiresHours < 0 ||
        expiresHours > 24 * 365)
      return featErr(out, 400, "Invite is not valid.");
    Invite invite;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      const Channel* channel = findChannelLocked(channelId);
      if (!channel) return featErr(out, 404, "Channel not found.");
      if (!isChannelMemberLocked(*channel, user.id) && !isAdminOrAbove(user))
        return featErr(out, 403, "Only members can make invites.");
      invite.code = randomHex(6);
      invite.channelId = channelId;
      invite.createdBy = user.id;
      invite.maxUses = maxUses;
      invite.uses = 0;
      invite.expiresAt = expiresHours > 0
          ? nowMs() + static_cast<long long>(expiresHours * 3600000) : 0;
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
      Channel updated;
      Json welcomeMsg;
      bool hasWelcome = false;
      Response res;
      {
        std::lock_guard<std::mutex> lock(g_dbMutex);
        Invite* invite = nullptr;
        for (auto& i : g_db.invites) if (i.code == code) invite = &i;
        if (!invite) return featErr(out, 404, "Invite not found.");
        if (invite->expiresAt > 0 && invite->expiresAt <= nowMs())
          return featErr(out, 403, "That invite has expired.");
        if (invite->maxUses > 0 && invite->uses >= invite->maxUses)
          return featErr(out, 403, "That invite has been used up.");
        Channel* channel = findChannelMutLocked(invite->channelId);
        if (!channel) return featErr(out, 404, "Channel not found.");
        bool wasMember = isChannelMemberLocked(*channel, user.id);
        materializeMembersLocked(*channel);
        if (!containsId(channel->members, user.id)) {
          channel->members.push_back(user.id);
          invite->uses++;
          if (!g_db.workspaceWelcome.empty()) {
            welcomeMsg = botMessageLocked(channel->id, g_db.workspaceWelcome);
            hasWelcome = true;
          }
        }
        (void)wasMember;
        updated = *channel;
        saveDbLocked();
        Json root = Json::object();
        root.set("ok", Json::boolean(true));
        root.set("channel", channelJsonLocked(*channel, user));
        res = jsonResponse(200, root);
      }
      if (hasWelcome) {
        Json data = Json::object(); data.set("message", welcomeMsg);
        broadcastToRoom("message", data, updated.id);
      }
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
    std::lock_guard<std::mutex> lock(g_dbMutex);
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
    Json root = Json::object();
    root.set("workspace", workspaceJsonLocked());
    saveDbLocked();
    out = jsonResponse(200, root);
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
    Json servers = Json::array();
    const char* stun = std::getenv("STUN_URL");
    Json stunEntry = Json::object();
    Json stunUrls = Json::array();
    stunUrls.arr.push_back(Json::string(
        stun && *stun ? stun : "stun:stun.l.google.com:19302"));
    stunEntry.set("urls", stunUrls);
    servers.arr.push_back(stunEntry);
    const char* turn = std::getenv("TURN_URL");
    if (turn && *turn) {
      Json turnEntry = Json::object();
      Json turnUrls = Json::array();
      turnUrls.arr.push_back(Json::string(turn));
      turnEntry.set("urls", turnUrls);
      const char* turnUser = std::getenv("TURN_USERNAME");
      const char* turnCred = std::getenv("TURN_CREDENTIAL");
      if (turnUser) turnEntry.set("username", Json::string(turnUser));
      if (turnCred) turnEntry.set("credential", Json::string(turnCred));
      servers.arr.push_back(turnEntry);
    }
    Json root = Json::object();
    root.set("iceServers", servers);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/call/signal" && method == "POST") {
    if (!rateAllow("call:" + user.id, 300, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string toUserId = body.getStr("toUserId");
    std::string kind = body.getStr("kind");
    std::string room = body.getStr("room");
    static const char* kinds[] = {"offer", "answer", "ice", "hangup", "ring",
        "accept", "decline", "join", "leave", "end", "screen-start",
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
                        kind == "huddle-leave";
        if (!roomKind || room.empty())
          return featErr(out, 400, "User not found.");
        if (!isJoinedRoomLocked(user, room))
          return featErr(out, 403, "Not a member of that channel.");
        if (room.rfind("dm.", 0) == 0) {
          for (auto& id : dmAudience(room))
            if (id != user.id) only.push_back(id);
        } else {
          const Channel* c = findChannelLocked(room);
          if (!c) return featErr(out, 400, "Channel not found.");
          for (auto& id : effectiveMembersLocked(*c))
            if (id != user.id) only.push_back(id);
        }
      } else {
        const User* target = findUserLocked(toUserId);
        if (!target || target->bot || toUserId == user.id)
          return featErr(out, 400, "User not found.");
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
        only.push_back(toUserId);
      }
    }
    Json payload = Json::object();
    payload.set("fromUserId", Json::string(user.id));
    payload.set("toUserId", Json::string(toUserId));
    payload.set("kind", Json::string(kind));
    payload.set("room", Json::string(room));
    payload.set("data", data ? *data : Json());
    broadcast("call_signal", payload, &only);
    out = jsonResponse(200, okJson);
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
    jsonRemoveKey(data, "token");
    jsonRemoveKey(data, "tokenHash");
    if (!validExtraDataObject(data))
      return featErr(out, 400, "Data is not valid or is too large.");
    std::string plainToken;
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
      saveDbLocked();
      root.set("item", extraJson(extra));
    }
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
    Json root = Json::object();
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
      Extra* extra = nullptr;
      for (auto& item : g_db.extras)
        if (item.id == id) extra = &item;
      if (!extra) return featErr(out, 404, "Item not found.");
      if (!canModifyExtraLocked(user, *extra))
        return featErr(out, 403, "You cannot do that.");
      if (method == "DELETE") {
        g_db.extras.erase(std::remove_if(g_db.extras.begin(), g_db.extras.end(),
            [&](const Extra& item) { return item.id == id; }),
            g_db.extras.end());
        saveDbLocked();
        out = jsonResponse(200, okJson);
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
      if (newRoom != extra->room && extraScope(extra->kind) == 2 &&
          !isModOrAbove(user)) {
        int status = 403;
        std::string error;
        if (!canCreateExtraLocked(user, extra->kind, newRoom, status, error))
          return featErr(out, status, error);
      }
      Json data;
      extraData(*extra, data);
      std::string savedTokenHash = data.getStr("tokenHash");
      if (body.find("data")) {
        const Json* dataField = body.find("data");
        if (dataField->type != Json::Obj)
          return featErr(out, 400, "Data must be an object.");
        data = *dataField;
        jsonRemoveKey(data, "token");
        jsonRemoveKey(data, "tokenHash");
        if (!validExtraDataObject(data))
          return featErr(out, 400, "Data is not valid or is too large.");
        if (!savedTokenHash.empty())
          data.set("tokenHash", Json::string(savedTokenHash));
      }
      bool approving = extra->kind == "join_request" &&
                       data.getStr("status") == "approved";
      if (approving && !isModOrAbove(user))
        return featErr(out, 403, "Only mods can approve join requests.");
      extra->room = newRoom;
      extra->targetId = newTarget;
      extra->dataJson = jsonStringify(data);
      extra->updated = nowMs();
      if (approving) {
        Channel* channel = findChannelMutLocked(extra->room);
        if (channel) {
          materializeMembersLocked(*channel);
          if (!containsId(channel->members, extra->ownerId))
            channel->members.push_back(extra->ownerId);
          joinedChannel = *channel;
          joinedChannelChanged = true;
        }
      }
      saveDbLocked();
      root.set("item", extraJson(*extra));
    }
    if (joinedChannelChanged)
      broadcastChannel("channel_updated", joinedChannel, user);
    out = jsonResponse(200, root);
    return true;
  }
  if (route == "/api/external/accept" && method == "POST") {
    if (!rateAllow("external-accept:" + user.id, 30, 60) ||
        !rateAllow("external-accept-ip:" + req.ip, 60, 60))
      return featErr(out, 429, "Slow down a bit.");
    std::string token = trim(body.getStr("token"));
    if (token.empty() || token.size() > 200)
      return featErr(out, 404, "Invite not found.");
    std::string hash = toHex(sha256(token));
    Channel joinedChannel;
    std::string room;
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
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
      long long expiresAt = inviteData.getInt("expiresAt");
      if (!inviteData.getStr("usedBy").empty() ||
          (expiresAt > 0 && expiresAt <= nowMs()))
        return featErr(out, 404, "Invite not found.");
      Channel* channel = findChannelMutLocked(invite->room);
      if (!channel) return featErr(out, 404, "Invite not found.");
      materializeMembersLocked(*channel);
      if (!containsId(channel->members, user.id))
        channel->members.push_back(user.id);
      joinedChannel = *channel;
      room = invite->room;
      inviteData.set("usedBy", Json::string(user.id));
      inviteData.set("usedAt", Json::number(static_cast<double>(nowMs())));
      invite->dataJson = jsonStringify(inviteData);
      invite->updated = nowMs();
      saveDbLocked();
    }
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

static Response handleApi(const Request& req) {
  const std::string& route = req.path;
  const std::string& method = req.method;
  bool stateChanging = method != "GET" && method != "HEAD";
  std::vector<std::string> parts = pathParts(route);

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
      if (!rateAllow("bearer-ip:" + req.ip, 120, 60))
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
          bool scopeOk = true;
          const Json* scopes = data.find("scopes");
          if (scopes && scopes->type == Json::Arr && !scopes->arr.empty()) {
            scopeOk = false;
            for (auto& scope : scopes->arr)
              if (scope.type == Json::Str && scope.str == "read")
                scopeOk = true;
          } else if (scopes && scopes->type == Json::Str &&
                     !scopes->str.empty()) {
            scopeOk = scopes->str.find("read") != std::string::npos;
          }
          if (!scopeOk) break;
          const User* owner = findUserLocked(extra.ownerId);
          if (owner && !owner->bot) {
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

  {
    Response featureRes;
    if (handleFeatures(req, auth, route, method, parts, query, featureRes))
      return featureRes;
  }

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
        !bodyFieldIs(body, "email", Json::Str) ||
        !bodyFieldIs(body, "pronouns", Json::Str) ||
        !bodyFieldIs(body, "presence", Json::Str) ||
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
      saveDbLocked();
      Json root = Json::object();
      root.set("me", publicUserLocked(*fresh, onlineUsers(), fresh->id));
      eventData.set("user", publicUserLocked(*fresh, onlineUsers()));
      res = jsonResponse(200, root);
    }
    broadcast("user_updated", eventData, nullptr);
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
        if (user.role == "guest" &&
            !isChannelMemberLocked(*channel, user.id))
          return errorResponse(403, "Guests can only use channels they are in.");
        if (channel->isPrivate && !isChannelMemberLocked(*channel, user.id))
          return errorResponse(403, "That channel is private.");
        if (channel->archived && !isChannelMemberLocked(*channel, user.id))
          return errorResponse(403, "Channel is archived.");
        bool wasMember = isChannelMemberLocked(*channel, user.id);
        materializeMembersLocked(*channel);
        if (!containsId(channel->members, user.id)) channel->members.push_back(user.id);
        updated = *channel;
        if (!wasMember && !g_db.workspaceWelcome.empty()) {
          welcomeMsg = botMessageLocked(channelId, g_db.workspaceWelcome);
          hasWelcome = true;
        }
        saveDbLocked();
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
    if (!rateAllow("msg:" + user.id, 120, 60))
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
        saveDbLocked();
      } else {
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
            if (!target || !canAccessRoomLocked(*target, room)) continue;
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
              if (target && canAccessRoomLocked(*target, room) &&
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
        saveDbLocked();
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
      g_db.messages.push_back(msg);
      g_db.reads[user.id][room] = msg.ts;
      notePostedLocked(user, room);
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
        msg->deleted = false;
      } else if (sub.empty() && method == "DELETE") {
        if (msg->authorId != user.id && !isModOrAbove(user))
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
      {"/js/panels.js", {"js/panels.js", "text/javascript; charset=utf-8"}},
      {"/js/settings.js", {"js/settings.js", "text/javascript; charset=utf-8"}},
      {"/js/call.js", {"js/call.js", "text/javascript; charset=utf-8"}},
      {"/js/slack.js", {"js/slack.js", "text/javascript; charset=utf-8"}},
      {"/css/base.css", {"css/base.css", "text/css; charset=utf-8"}},
      {"/css/layout.css", {"css/layout.css", "text/css; charset=utf-8"}},
      {"/css/messages.css", {"css/messages.css", "text/css; charset=utf-8"}},
      {"/css/modals.css", {"css/modals.css", "text/css; charset=utf-8"}},
      {"/css/panels.css", {"css/panels.css", "text/css; charset=utf-8"}},
      {"/css/slack.css", {"css/slack.css", "text/css; charset=utf-8"}}};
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
  {
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!oauthEnsureProviderLocked()) {
      std::cerr << "[hacko] could not set up built-in SSO.\n";
      return 1;
    }
  }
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
