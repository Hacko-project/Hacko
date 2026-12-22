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

// Link unfurl for plain http only. Resolves the host, refuses private,
// loopback and link-local addresses, rechecks every redirect.
static bool isPrivateIpv4(uint32_t ip) {  // host byte order
  uint32_t a = ip >> 24, b = (ip >> 16) & 0xff;
  if (a == 0 || a == 10 || a == 127) return true;
  if (a == 172 && b >= 16 && b <= 31) return true;
  if (a == 192 && b == 168) return true;
  if (a == 169 && b == 254) return true;
  if (a == 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}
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
static std::string unfurlOnce(const std::string& url, std::string& title,
                              std::string& description,
                              std::string& redirectTo) {
  redirectTo.clear();
  if (url.rfind("https://", 0) == 0)
    return "Only http links can be unfurled.";
  if (url.rfind("http://", 0) != 0) return "That link is not valid.";
  std::string rest = url.substr(7);
  size_t slash = rest.find('/');
  std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
  std::string path = slash == std::string::npos ? "/" : rest.substr(slash);
  if (authority.empty() || authority.find('@') != std::string::npos ||
      authority.find(' ') != std::string::npos || path.size() > 2000 ||
      hasControl(url, false))
    return "That link is not valid.";
  std::string host = authority;
  int port = 80;
  size_t colon = authority.rfind(':');
  if (colon != std::string::npos) {
    host = authority.substr(0, colon);
    std::string portText = authority.substr(colon + 1);
    if (portText.empty() || portText.size() > 5) return "That link is not valid.";
    for (char c : portText) if (c < '0' || c > '9') return "That link is not valid.";
    port = std::atoi(portText.c_str());
    if (port < 1 || port > 65535) return "That link is not valid.";
  }
  if (host.empty() || host.size() > 253) return "That link is not valid.";
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* results = nullptr;
  if (getaddrinfo(host.c_str(), nullptr, &hints, &results) != 0 || !results)
    return "That link could not be reached.";
  sockaddr_in target{};
  bool haveTarget = false;
  for (addrinfo* ai = results; ai; ai = ai->ai_next) {
    if (ai->ai_family != AF_INET) continue;
    sockaddr_in* sin = reinterpret_cast<sockaddr_in*>(ai->ai_addr);
    uint32_t ip = ntohl(sin->sin_addr.s_addr);
    if (isPrivateIpv4(ip)) {
      freeaddrinfo(results);
      return "That link points to a private address.";
    }
    if (!haveTarget) { target = *sin; haveTarget = true; }
  }
  freeaddrinfo(results);
  if (!haveTarget) return "That link could not be reached.";
  target.sin_port = htons(static_cast<uint16_t>(port));
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return "That link could not be reached.";
  timeval tv{3, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  int rc = connect(fd, reinterpret_cast<sockaddr*>(&target), sizeof(target));
  if (rc != 0 && errno == EINPROGRESS) {
    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(fd, &wfds);
    timeval wait{3, 0};
    if (select(fd + 1, nullptr, &wfds, nullptr, &wait) <= 0) rc = -1;
    else {
      int err = 0;
      socklen_t len = sizeof(err);
      getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
      rc = err == 0 ? 0 : -1;
    }
  }
  fcntl(fd, F_SETFL, flags);
  if (rc != 0) { close(fd); return "That link could not be reached."; }
  std::string request = "GET " + path + " HTTP/1.1\r\nHost: " + authority +
      "\r\nUser-Agent: Hacko\r\nAccept: text/html\r\nConnection: close\r\n\r\n";
  if (!sendAllFd(fd, request, false)) {
    close(fd);
    return "That link could not be reached.";
  }
  std::string raw;
  char buf[8192];
  long long deadline = nowMs() + 3000;
  while (raw.size() < 256 * 1024 && nowMs() < deadline) {
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n > 0) raw.append(buf, static_cast<size_t>(n));
    else if (n < 0 && errno == EINTR) continue;
    else break;
  }
  close(fd);
  size_t headerEnd = raw.find("\r\n\r\n");
  if (headerEnd == std::string::npos) return "That link could not be read.";
  std::string head = toLower(raw.substr(0, headerEnd));
  std::string bodyText = raw.substr(headerEnd + 4);
  int status = 0;
  std::sscanf(raw.c_str(), "HTTP/%*s %d", &status);
  if (status >= 300 && status < 400) {
    size_t pos = head.find("location:");
    if (pos == std::string::npos) return "That link could not be read.";
    size_t start = pos + 9;
    size_t end = head.find("\r\n", start);
    std::string location = trim(raw.substr(start, end - start));
    if (location.rfind("http://", 0) == 0 ||
        location.rfind("https://", 0) == 0) {
      redirectTo = location;
    } else if (!location.empty() && location[0] == '/') {
      redirectTo = "http://" + authority + location;
    } else {
      return "That link could not be read.";
    }
    return "";
  }
  if (status != 200) return "That link could not be read.";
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
  size_t metaPos = 0;
  while ((metaPos = lower.find("<meta", metaPos)) != std::string::npos) {
    size_t end = lower.find('>', metaPos);
    if (end == std::string::npos) break;
    std::string tag = bodyText.substr(metaPos, end - metaPos);
    std::string tagLower = toLower(tag);
    if (tagLower.find("description") != std::string::npos) {
      size_t contentPos = tagLower.find("content=");
      if (contentPos != std::string::npos) {
        size_t start = contentPos + 8;
        if (start < tag.size() && (tag[start] == '"' || tag[start] == '\'')) {
          char quote = tag[start++];
          size_t closeQuote = tag.find(quote, start);
          if (closeQuote != std::string::npos)
            description = trim(htmlEntityDecode(
                tag.substr(start, closeQuote - start)));
        }
      }
      if (!description.empty()) break;
    }
    metaPos = end + 1;
  }
  if (title.size() > 300) title = title.substr(0, 300);
  if (description.size() > 500) description = description.substr(0, 500);
  if (!validUtf8(title)) title.clear();
  if (!validUtf8(description)) description.clear();
  return "";
}
static std::string unfurlUrl(const std::string& url, std::string& title,
                             std::string& description,
                             std::string& finalUrl) {
  std::string current = url;
  for (int hop = 0; hop <= 2; hop++) {
    std::string redirectTo;
    std::string error = unfurlOnce(current, title, description, redirectTo);
    if (!error.empty()) return error;
    if (redirectTo.empty()) {
      finalUrl = current;
      return "";
    }
    current = redirectTo;
  }
  return "That link redirected too many times.";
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
      bool wasOwner = freshCopy.role == "owner";
      for (auto& m : g_db.messages) {
        if (m.authorId == user.id) {
          m.authorId = "u_deleted";
          m.webhookName = "Deleted user";
        }
        for (auto it = m.reactions.begin(); it != m.reactions.end();) {
          it->second.erase(std::remove(it->second.begin(), it->second.end(),
                                       user.id), it->second.end());
          if (it->second.empty()) it = m.reactions.erase(it);
          else ++it;
        }
        for (auto& option : m.pollOptions)
          option.votes.erase(std::remove(option.votes.begin(),
                                         option.votes.end(), user.id),
                             option.votes.end());
        m.seenBy.erase(std::remove(m.seenBy.begin(), m.seenBy.end(), user.id),
                       m.seenBy.end());
      }
      for (auto& c : g_db.channels)
        c.members.erase(std::remove(c.members.begin(), c.members.end(), user.id),
                        c.members.end());
      for (auto it = g_db.sessions.begin(); it != g_db.sessions.end();)
        it = it->second.userId == user.id ? g_db.sessions.erase(it) : std::next(it);
      g_db.reads.erase(user.id);
      auto dropUser = [&](auto& list) {
        list.erase(std::remove_if(list.begin(), list.end(),
            [&](const auto& item) { return item.userId == user.id; }),
            list.end());
      };
      dropUser(g_db.reminders); dropUser(g_db.scheduled);
      dropUser(g_db.drafts); dropUser(g_db.roomPrefs);
      dropUser(g_db.threadFollows); dropUser(g_db.keywordAlerts);
      dropUser(g_db.savedSearches); dropUser(g_db.loginHistory);
      g_db.extras.erase(std::remove_if(g_db.extras.begin(), g_db.extras.end(),
          [&](const Extra& e) { return e.ownerId == user.id; }),
          g_db.extras.end());
      g_db.blocks.erase(std::remove_if(g_db.blocks.begin(), g_db.blocks.end(),
          [&](const PairRel& r) {
            return r.userId == user.id || r.targetId == user.id;
          }), g_db.blocks.end());
      g_db.userMutes.erase(std::remove_if(g_db.userMutes.begin(),
          g_db.userMutes.end(), [&](const PairRel& r) {
            return r.userId == user.id || r.targetId == user.id;
          }), g_db.userMutes.end());
      g_db.users.erase(std::remove_if(g_db.users.begin(), g_db.users.end(),
          [&](const User& u) { return u.id == user.id; }), g_db.users.end());
      if (wasOwner) {
        bool anyOwner = false;
        for (auto& u : g_db.users) if (u.role == "owner" && !u.bot) anyOwner = true;
        if (!anyOwner)
          for (auto& u : g_db.users)
            if (!u.bot) { u.role = "owner"; syncAdminFlag(u); break; }
      }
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
    if (dataText.size() > 16000)
      return featErr(out, 400, "Call signal is too large.");
    {
      std::lock_guard<std::mutex> lock(g_dbMutex);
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
    }
    Json payload = Json::object();
    payload.set("fromUserId", Json::string(user.id));
    payload.set("toUserId", Json::string(toUserId));
    payload.set("kind", Json::string(kind));
    payload.set("room", Json::string(room));
    payload.set("data", data ? *data : Json());
    std::vector<std::string> only{toUserId};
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
      msgs.push_back(&m);
    }
    std::sort(msgs.begin(), msgs.end(),
              [](const Message* a, const Message* b) { return a->ts < b->ts; });
    if (msgs.size() > 200) msgs.erase(msgs.begin(), msgs.end() - 200);
    struct Sentence {
      std::string text;
      size_t order = 0;
      double score = 0;
      bool question = false;
      bool decision = false;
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
        sentence.order = order++;
        sentence.question = terminator == '?';
        std::string lower = toLower(text);
        static const char* decisionWords[] = {
            "decided", "decision", "agreed", "agree to", "action",
            "todo", "to do", "will do", "lets ", "let's", "plan is",
            "going with", "chosen", "approved"};
        for (auto* word : decisionWords)
          if (lower.find(word) != std::string::npos) sentence.decision = true;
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
    Json root = Json::object();
    Json summary = Json::array();
    for (auto& sentence : ranked)
      summary.arr.push_back(Json::string(sentence.text));
    Json decisions = Json::array();
    Json questions = Json::array();
    for (auto& sentence : sentences) {
      if (sentence.decision && decisions.arr.size() < 5)
        decisions.arr.push_back(Json::string(sentence.text));
      if (sentence.question && questions.arr.size() < 5)
        questions.arr.push_back(Json::string(sentence.text));
    }
    root.set("summary", summary);
    root.set("decisions", decisions);
    root.set("questions", questions);
    root.set("participants", strListJson(participants));
    root.set("messageCount", Json::number(static_cast<double>(msgs.size())));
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
