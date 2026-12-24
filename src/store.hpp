#pragma once
// Data model and persistence. Single translation unit: hacko-server.cpp
// includes this header once. g_dataFile is defined in hacko-server.cpp.
// Persistence is SQLite by default (WAL, prepared statements only), or
// MySQL/MariaDB when HACKO_DB=mysql. Personal fields
// and message text are AES-256-GCM encrypted before they reach SQL.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <deque>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>
#include "crypto.hpp"
#include "json.hpp"
#include "encrypt.hpp"
#include "sqlite.hpp"

extern std::string g_dataFile;
static std::string g_dbPath;  // actual SQLite file (DATA_FILE may be .json)
static long long g_startedAtSec = 0;

static long long nowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
}
static long long nowSec() { return nowMs() / 1000; }

struct User {
  std::string id, username, displayName, status, saltHex, hashHex;
  std::string bio, timezone, statusEmoji, avatarColor;
  std::string email, pronouns;
  std::vector<std::string> links;
  std::string presence = "online";  // online, away, busy
  std::string role = "member";      // owner, admin, mod, member
  bool banned = false;
  long long timeoutUntil = 0;
  std::string totpSecretEnc;  // encryptField(base32 secret)
  bool totpEnabled = false;
  int iterations = PBKDF2_ITERATIONS;
  bool bot = false;
  bool admin = false;  // kept in sync: role is owner or admin
  bool dnd = false;
  long long created = 0;
  long long lastSeen = 0;
  std::vector<std::string> savedMessageIds;
};
struct Channel {
  std::string id, name, topic, createdBy;
  std::string description, category;
  long long slowModeSec = 0;
  bool readOnly = false;
  long long created = 0;
  bool isPrivate = false;
  bool archived = false;
  // membersSet is false only for channels from old data files (and the
  // seeded channels): a public channel with no member list counts as
  // joined for everyone. New channels always set it.
  bool membersSet = false;
  std::vector<std::string> members;
};
struct Attachment {
  std::string id, name, type, url;
  long long size = 0;
  bool image = false;
};
struct PollOption {
  std::string text;
  std::vector<std::string> votes;
};
struct Message {
  std::string id, room, authorId, text, parentId;
  std::string quoteId;
  long long ts = 0;
  bool edited = false, deleted = false;
  std::vector<std::pair<long long, std::string>> editHistory;  // ts, old text
  std::map<std::string, std::vector<std::string>> reactions;
  std::string type = "text";  // text, poll, system
  std::vector<Attachment> attachments;
  std::string pollQuestion;
  std::vector<PollOption> pollOptions;
  bool pollAnonymous = false, pollMultiple = false, pollClosed = false;
  bool pinned = false;
  bool hasForward = false;
  std::string forwardedRoom, forwardedAuthor;
  std::vector<std::string> seenBy;
  std::string webhookName;
};
struct Session {
  std::string userId, csrfHash;
  long long expires = 0;
};
struct FileMeta {
  std::string id, name, type, storedName, uploaderId;
  long long size = 0;
  long long created = 0;
};
struct Reminder {
  std::string id, userId, messageId, room, text;
  long long fireAt = 0;
  long long repeatSec = 0;
  bool done = false;
};
struct Scheduled {
  std::string id, userId, room, text, parentId, quoteId;
  long long sendAt = 0;
  long long repeatSec = 0;
  std::vector<Attachment> attachments;
};
struct Webhook {
  std::string id, channelId, name, tokenHash, createdBy;
  long long created = 0;
};
struct AuditEvent {
  long long ts = 0;
  std::string event, detail;
};
struct LoginHistory {
  std::string id, userId, usernameIdx, ip;
  long long ts = 0;
  bool ok = false;
};
struct PairRel { std::string userId, targetId; };  // blocks and user mutes
struct Draft {
  std::string userId, room, text;
  long long updated = 0;
};
struct RoomPref {
  std::string userId, room, notifyLevel = "all";  // all, mentions, none
  bool muted = false, starred = false;
};
struct ThreadFollow { std::string userId, messageId; };
struct Invite {
  std::string code, channelId, createdBy;
  // Org the invite joins the user to. Empty means derive it from the
  // channel mapping, or the default org for a workspace invite. Org
  // only invites (no channel) persist this in the workspace_invite
  // extra data below.
  std::string orgId;
  long long maxUses = 0, uses = 0, expiresAt = 0, created = 0;
};
struct SlashCommand {
  std::string id, name, response, createdBy;
  long long created = 0;
};
struct Autoreply {
  std::string id, keyword, response, createdBy;
  long long created = 0;
};
struct KeywordAlert {
  std::string id, userId, keyword;
};
struct CanvasDoc {
  std::string channelId, text, editorId;
  long long updated = 0;
};
struct TaskItem {
  std::string id, channelId, title, assigneeId, createdBy;
  long long dueAt = 0, created = 0;
  bool done = false;
};
struct EventItem {
  std::string id, channelId, title, description, createdBy;
  long long startsAt = 0, created = 0;
  std::map<std::string, std::string> rsvps;  // userId -> yes/no/maybe
};
struct Bookmark {
  std::string id, channelId, label, url, createdBy;
  long long created = 0;
};
struct CustomEmoji {
  std::string name, fileId, createdBy;
  long long created = 0;
};
struct SavedSearch {
  std::string id, userId, q;
};
// Generic feature record. dataJson is a JSON object string, encrypted at
// rest in the extras table like message text.
struct Extra {
  std::string id, kind, ownerId, room, targetId, dataJson;
  long long created = 0, updated = 0;
};
struct Db {
  std::vector<User> users;
  std::vector<Channel> channels;
  std::vector<Message> messages;
  std::map<std::string, Session> sessions;  // key is sha256(session token) hex
  std::map<std::string, std::map<std::string, long long>> reads;
  std::vector<FileMeta> files;
  std::vector<Reminder> reminders;
  std::vector<Scheduled> scheduled;
  std::vector<Webhook> webhooks;
  std::vector<LoginHistory> loginHistory;
  std::vector<PairRel> blocks;
  std::vector<PairRel> userMutes;
  std::vector<Draft> drafts;
  std::vector<RoomPref> roomPrefs;
  std::vector<ThreadFollow> threadFollows;
  std::vector<Invite> invites;
  std::vector<SlashCommand> commands;
  std::vector<Autoreply> autoreplies;
  std::vector<KeywordAlert> keywordAlerts;
  std::vector<CanvasDoc> canvases;
  std::vector<TaskItem> tasks;
  std::vector<EventItem> events;
  std::vector<Bookmark> bookmarks;
  std::vector<CustomEmoji> emoji;
  std::vector<SavedSearch> savedSearches;
  std::vector<Extra> extras;
  std::vector<std::string> wordFilter;
  std::string workspaceName = "Hacko";
  std::string workspaceIcon;
  std::string workspaceWelcome;
  // Admin invite-only toggle. Set=false means use HACKO_INVITE_ONLY.
  // Persisted as a workspace_invite_only __kv extra, same shape the
  // Node server reads and writes, so a shared MySQL keeps the toggle.
  bool workspaceInviteOnlySet = false;
  bool workspaceInviteOnly = false;
};
static Db g_db;
static std::mutex g_dbMutex;
static std::deque<AuditEvent> g_auditRing;

static std::string makeId(const std::string& prefix) { return prefix + "_" + randomHex(8); }
static void syncAdminFlag(User& u) {
  u.admin = (u.role == "owner" || u.role == "admin");
}
static bool isModOrAbove(const User& u) {
  return u.role == "owner" || u.role == "admin" || u.role == "mod" || u.admin;
}
static bool isAdminOrAbove(const User& u) {
  return u.role == "owner" || u.role == "admin" || u.admin;
}
static bool isOwner(const User& u) { return u.role == "owner"; }

static Json strListJson(const std::vector<std::string>& list) {
  Json out = Json::array();
  for (auto& s : list) out.arr.push_back(Json::string(s));
  return out;
}
static std::vector<std::string> strListFrom(const Json& j, const std::string& key) {
  std::vector<std::string> out;
  const Json* v = j.find(key);
  if (v && v->type == Json::Arr)
    for (auto& item : v->arr)
      if (item.type == Json::Str && out.size() < 100000) out.push_back(item.str);
  return out;
}
static Json attachmentJson(const Attachment& a) {
  Json j = Json::object();
  j.set("id", Json::string(a.id));
  j.set("name", Json::string(a.name));
  j.set("size", Json::number(static_cast<double>(a.size)));
  j.set("type", Json::string(a.type));
  j.set("url", Json::string(a.url));
  j.set("image", Json::boolean(a.image));
  return j;
}
static Attachment attachmentFrom(const Json& j) {
  Attachment a;
  a.id = j.getStr("id"); a.name = j.getStr("name"); a.type = j.getStr("type");
  a.url = j.getStr("url"); a.size = j.getInt("size"); a.image = j.getBool("image");
  return a;
}
static Json attachmentsJson(const std::vector<Attachment>& list) {
  Json out = Json::array();
  for (auto& a : list) out.arr.push_back(attachmentJson(a));
  return out;
}
static std::vector<Attachment> attachmentsFrom(const Json& j, const std::string& key) {
  std::vector<Attachment> out;
  const Json* v = j.find(key);
  if (v && v->type == Json::Arr)
    for (auto& item : v->arr)
      if (item.type == Json::Obj && out.size() < 20) out.push_back(attachmentFrom(item));
  return out;
}

static void seedDb(Db& db) {
  User bot;
  bot.id = "u_hacko"; bot.username = "hacko"; bot.displayName = "Hacko";
  bot.bot = true; bot.created = nowMs();
  db.users.push_back(bot);
  const char* names[][2] = {
      {"general", "General chat for everyone"},
      {"random", "Anything goes"},
      {"announcements", "News and updates"}};
  for (auto& n : names) {
    Channel c;
    c.id = std::string("c_") + n[0]; c.name = n[0]; c.topic = n[1];
    c.createdBy = bot.id; c.created = nowMs();
    db.channels.push_back(c);
  }
  const char* welcomes[][2] = {
      {"c_general", "Welcome to Hacko. This is the general channel, say hi."},
      {"c_announcements", "Welcome to the workspace. Updates will land here."},
      {"c_random", "Random stuff goes here."}};
  for (auto& w : welcomes) {
    Message m;
    m.id = makeId("m"); m.room = w[0]; m.authorId = bot.id; m.text = w[1]; m.ts = nowMs();
    db.messages.push_back(m);
  }
}
// JSON form is only for importing legacy data files and channel export.
// It is never written to disk as the store any more.
[[maybe_unused]] static Json dbToJson(const Db& db) {
  Json root = Json::object();
  Json users = Json::array();
  for (auto& u : db.users) {
    Json j = Json::object();
    j.set("id", Json::string(u.id));
    j.set("username", Json::string(u.username));
    j.set("displayName", Json::string(u.displayName));
    j.set("status", Json::string(u.status));
    j.set("salt", Json::string(u.saltHex));
    j.set("passHash", Json::string(u.hashHex));
    j.set("iterations", Json::number(u.iterations));
    j.set("bot", Json::boolean(u.bot));
    j.set("created", Json::number(static_cast<double>(u.created)));
    j.set("admin", Json::boolean(u.admin));
    j.set("role", Json::string(u.role));
    j.set("bio", Json::string(u.bio));
    j.set("email", Json::string(u.email));
    j.set("pronouns", Json::string(u.pronouns));
    j.set("links", strListJson(u.links));
    j.set("presence", Json::string(u.presence));
    j.set("timezone", Json::string(u.timezone));
    j.set("dnd", Json::boolean(u.dnd));
    j.set("statusEmoji", Json::string(u.statusEmoji));
    j.set("avatarColor", Json::string(u.avatarColor));
    j.set("lastSeen", Json::number(static_cast<double>(u.lastSeen)));
    j.set("savedMessageIds", strListJson(u.savedMessageIds));
    users.arr.push_back(j);
  }
  root.set("users", users);
  Json channels = Json::array();
  for (auto& c : db.channels) {
    Json j = Json::object();
    j.set("id", Json::string(c.id)); j.set("name", Json::string(c.name));
    j.set("topic", Json::string(c.topic)); j.set("createdBy", Json::string(c.createdBy));
    j.set("description", Json::string(c.description));
    j.set("category", Json::string(c.category));
    j.set("slowModeSec", Json::number(static_cast<double>(c.slowModeSec)));
    j.set("readOnly", Json::boolean(c.readOnly));
    j.set("created", Json::number(static_cast<double>(c.created)));
    j.set("private", Json::boolean(c.isPrivate));
    j.set("archived", Json::boolean(c.archived));
    j.set("membersSet", Json::boolean(c.membersSet));
    j.set("members", strListJson(c.members));
    channels.arr.push_back(j);
  }
  root.set("channels", channels);
  Json messages = Json::array();
  for (auto& m : db.messages) {
    Json j = Json::object();
    j.set("id", Json::string(m.id)); j.set("room", Json::string(m.room));
    j.set("authorId", Json::string(m.authorId));
    j.set("text", Json::string(m.deleted ? "" : m.text));
    j.set("ts", Json::number(static_cast<double>(m.ts)));
    j.set("parentId", m.parentId.empty() ? Json() : Json::string(m.parentId));
    j.set("quoteId", m.quoteId.empty() ? Json() : Json::string(m.quoteId));
    j.set("edited", Json::boolean(m.edited));
    j.set("deleted", Json::boolean(m.deleted));
    Json reactions = Json::object();
    for (auto& kv : m.reactions) reactions.set(kv.first, strListJson(kv.second));
    j.set("reactions", reactions);
    j.set("type", Json::string(m.type));
    j.set("attachments", attachmentsJson(m.attachments));
    if (m.type == "poll") {
      Json poll = Json::object();
      poll.set("question", Json::string(m.pollQuestion));
      poll.set("anonymous", Json::boolean(m.pollAnonymous));
      poll.set("multiple", Json::boolean(m.pollMultiple));
      poll.set("closed", Json::boolean(m.pollClosed));
      Json options = Json::array();
      for (auto& o : m.pollOptions) {
        Json oj = Json::object();
        oj.set("text", Json::string(o.text));
        oj.set("votes", strListJson(o.votes));
        options.arr.push_back(oj);
      }
      poll.set("options", options);
      j.set("poll", poll);
    }
    j.set("pinned", Json::boolean(m.pinned));
    if (m.hasForward) {
      Json fwd = Json::object();
      fwd.set("room", Json::string(m.forwardedRoom));
      fwd.set("authorName", Json::string(m.forwardedAuthor));
      j.set("forwardedFrom", fwd);
    }
    j.set("seenBy", strListJson(m.seenBy));
    j.set("webhookName", Json::string(m.webhookName));
    messages.arr.push_back(j);
  }
  root.set("messages", messages);
  Json sessions = Json::array();
  for (auto& kv : db.sessions) {
    Json j = Json::object();
    j.set("tokenHash", Json::string(kv.first));
    j.set("userId", Json::string(kv.second.userId));
    j.set("csrfHash", Json::string(kv.second.csrfHash));
    j.set("expires", Json::number(static_cast<double>(kv.second.expires)));
    sessions.arr.push_back(j);
  }
  root.set("sessions", sessions);
  Json reads = Json::object();
  for (auto& kv : db.reads) {
    Json inner = Json::object();
    for (auto& r : kv.second) inner.set(r.first, Json::number(static_cast<double>(r.second)));
    reads.set(kv.first, inner);
  }
  root.set("reads", reads);
  Json files = Json::array();
  for (auto& f : db.files) {
    Json j = Json::object();
    j.set("id", Json::string(f.id)); j.set("name", Json::string(f.name));
    j.set("size", Json::number(static_cast<double>(f.size)));
    j.set("type", Json::string(f.type));
    j.set("storedName", Json::string(f.storedName));
    j.set("uploaderId", Json::string(f.uploaderId));
    j.set("created", Json::number(static_cast<double>(f.created)));
    files.arr.push_back(j);
  }
  root.set("files", files);
  Json reminders = Json::array();
  for (auto& r : db.reminders) {
    Json j = Json::object();
    j.set("id", Json::string(r.id)); j.set("userId", Json::string(r.userId));
    j.set("messageId", Json::string(r.messageId)); j.set("room", Json::string(r.room));
    j.set("text", Json::string(r.text));
    j.set("fireAt", Json::number(static_cast<double>(r.fireAt)));
    j.set("repeatSec", Json::number(static_cast<double>(r.repeatSec)));
    j.set("done", Json::boolean(r.done));
    reminders.arr.push_back(j);
  }
  root.set("reminders", reminders);
  Json scheduled = Json::array();
  for (auto& s : db.scheduled) {
    Json j = Json::object();
    j.set("id", Json::string(s.id)); j.set("userId", Json::string(s.userId));
    j.set("room", Json::string(s.room)); j.set("text", Json::string(s.text));
    j.set("parentId", s.parentId.empty() ? Json() : Json::string(s.parentId));
    j.set("sendAt", Json::number(static_cast<double>(s.sendAt)));
    j.set("repeatSec", Json::number(static_cast<double>(s.repeatSec)));
    j.set("attachments", attachmentsJson(s.attachments));
    scheduled.arr.push_back(j);
  }
  root.set("scheduled", scheduled);
  Json webhooks = Json::array();
  for (auto& w : db.webhooks) {
    Json j = Json::object();
    j.set("id", Json::string(w.id)); j.set("channelId", Json::string(w.channelId));
    j.set("name", Json::string(w.name)); j.set("tokenHash", Json::string(w.tokenHash));
    j.set("createdBy", Json::string(w.createdBy));
    j.set("created", Json::number(static_cast<double>(w.created)));
    webhooks.arr.push_back(j);
  }
  root.set("webhooks", webhooks);
  return root;
}
static bool dbFromJson(const Json& root, Db& db) {
  const Json* users = root.find("users");
  const Json* channels = root.find("channels");
  const Json* messages = root.find("messages");
  if (!users || users->type != Json::Arr || !channels || channels->type != Json::Arr ||
      !messages || messages->type != Json::Arr) return false;
  for (auto& j : users->arr) {
    User u;
    u.id = j.getStr("id"); u.username = j.getStr("username");
    u.displayName = j.getStr("displayName"); u.status = j.getStr("status");
    u.saltHex = j.getStr("salt");
    u.hashHex = j.getStr("passHash");
    u.iterations = static_cast<int>(j.getInt("iterations", PBKDF2_ITERATIONS));
    u.bot = j.getBool("bot"); u.created = j.getInt("created");
    u.admin = j.getBool("admin");
    u.role = j.getStr("role", u.admin ? "admin" : "member");
    u.bio = j.getStr("bio"); u.timezone = j.getStr("timezone");
    u.email = j.getStr("email"); u.pronouns = j.getStr("pronouns");
    u.links = strListFrom(j, "links");
    u.presence = j.getStr("presence", "online");
    u.banned = j.getBool("banned"); u.timeoutUntil = j.getInt("timeoutUntil");
    u.dnd = j.getBool("dnd"); u.statusEmoji = j.getStr("statusEmoji");
    u.avatarColor = j.getStr("avatarColor"); u.lastSeen = j.getInt("lastSeen");
    u.savedMessageIds = strListFrom(j, "savedMessageIds");
    if (!u.id.empty() && !u.username.empty()) db.users.push_back(u);
  }
  // Old data files have no admin: the first real user becomes owner.
  bool anyAdmin = false;
  for (auto& u : db.users) if ((u.admin || u.role == "owner" || u.role == "admin") && !u.bot) anyAdmin = true;
  if (!anyAdmin)
    for (auto& u : db.users) if (!u.bot) { u.role = "owner"; break; }
  bool anyOwner = false;
  for (auto& u : db.users) if (u.role == "owner" && !u.bot) anyOwner = true;
  if (!anyOwner)
    for (auto& u : db.users)
      if (!u.bot && (u.admin || u.role == "admin")) { u.role = "owner"; break; }
  for (auto& u : db.users) syncAdminFlag(u);
  for (auto& j : channels->arr) {
    Channel c;
    c.id = j.getStr("id"); c.name = j.getStr("name"); c.topic = j.getStr("topic");
    c.createdBy = j.getStr("createdBy"); c.created = j.getInt("created");
    c.description = j.getStr("description"); c.category = j.getStr("category");
    c.slowModeSec = j.getInt("slowModeSec"); c.readOnly = j.getBool("readOnly");
    c.isPrivate = j.getBool("private"); c.archived = j.getBool("archived");
    c.membersSet = j.getBool("membersSet");
    c.members = strListFrom(j, "members");
    if (!c.id.empty()) db.channels.push_back(c);
  }
  for (auto& j : messages->arr) {
    Message m;
    m.id = j.getStr("id"); m.room = j.getStr("room"); m.authorId = j.getStr("authorId");
    m.text = j.getStr("text"); m.ts = j.getInt("ts");
    m.parentId = j.getStr("parentId"); m.quoteId = j.getStr("quoteId");
    m.edited = j.getBool("edited"); m.deleted = j.getBool("deleted");
    const Json* reactions = j.find("reactions");
    if (reactions && reactions->type == Json::Obj) {
      for (auto& kv : reactions->obj) {
        if (kv.second.type != Json::Arr) continue;
        for (auto& uid : kv.second.arr)
          if (uid.type == Json::Str) m.reactions[kv.first].push_back(uid.str);
      }
    }
    m.type = j.getStr("type", "text");
    if (m.type != "poll" && m.type != "system") m.type = "text";
    m.attachments = attachmentsFrom(j, "attachments");
    const Json* poll = j.find("poll");
    if (poll && poll->type == Json::Obj) {
      m.pollQuestion = poll->getStr("question");
      m.pollAnonymous = poll->getBool("anonymous");
      m.pollMultiple = poll->getBool("multiple");
      m.pollClosed = poll->getBool("closed");
      const Json* options = poll->find("options");
      if (options && options->type == Json::Arr)
        for (auto& oj : options->arr) {
          if (oj.type != Json::Obj) continue;
          PollOption o;
          o.text = oj.getStr("text");
          o.votes = strListFrom(oj, "votes");
          m.pollOptions.push_back(o);
        }
    }
    m.pinned = j.getBool("pinned");
    const Json* fwd = j.find("forwardedFrom");
    if (fwd && fwd->type == Json::Obj) {
      m.hasForward = true;
      m.forwardedRoom = fwd->getStr("room");
      m.forwardedAuthor = fwd->getStr("authorName");
    }
    m.seenBy = strListFrom(j, "seenBy");
    m.webhookName = j.getStr("webhookName");
    if (!m.id.empty()) db.messages.push_back(m);
  }
  const Json* sessions = root.find("sessions");
  if (sessions && sessions->type == Json::Arr) {
    for (auto& j : sessions->arr) {
      Session s;
      s.userId = j.getStr("userId"); s.csrfHash = j.getStr("csrfHash");
      s.expires = j.getInt("expires");
      std::string hash = j.getStr("tokenHash");
      if (!hash.empty() && s.expires > nowSec()) db.sessions[hash] = s;
    }
  }
  const Json* reads = root.find("reads");
  if (reads && reads->type == Json::Obj) {
    for (auto& kv : reads->obj) {
      if (kv.second.type != Json::Obj) continue;
      for (auto& r : kv.second.obj)
        if (r.second.type == Json::Num)
          db.reads[kv.first][r.first] = static_cast<long long>(r.second.num);
    }
  }
  const Json* files = root.find("files");
  if (files && files->type == Json::Arr)
    for (auto& j : files->arr) {
      FileMeta f;
      f.id = j.getStr("id"); f.name = j.getStr("name"); f.size = j.getInt("size");
      f.type = j.getStr("type"); f.storedName = j.getStr("storedName");
      f.uploaderId = j.getStr("uploaderId"); f.created = j.getInt("created");
      if (!f.id.empty() && !f.storedName.empty()) db.files.push_back(f);
    }
  const Json* reminders = root.find("reminders");
  if (reminders && reminders->type == Json::Arr)
    for (auto& j : reminders->arr) {
      Reminder r;
      r.id = j.getStr("id"); r.userId = j.getStr("userId");
      r.messageId = j.getStr("messageId"); r.room = j.getStr("room");
      r.text = j.getStr("text"); r.fireAt = j.getInt("fireAt");
      r.repeatSec = j.getInt("repeatSec");
      r.done = j.getBool("done");
      if (!r.id.empty()) db.reminders.push_back(r);
    }
  const Json* scheduled = root.find("scheduled");
  if (scheduled && scheduled->type == Json::Arr)
    for (auto& j : scheduled->arr) {
      Scheduled s;
      s.id = j.getStr("id"); s.userId = j.getStr("userId");
      s.room = j.getStr("room"); s.text = j.getStr("text");
      s.parentId = j.getStr("parentId"); s.sendAt = j.getInt("sendAt");
      s.repeatSec = j.getInt("repeatSec");
      s.attachments = attachmentsFrom(j, "attachments");
      if (!s.id.empty()) db.scheduled.push_back(s);
    }
  const Json* webhooks = root.find("webhooks");
  if (webhooks && webhooks->type == Json::Arr)
    for (auto& j : webhooks->arr) {
      Webhook w;
      w.id = j.getStr("id"); w.channelId = j.getStr("channelId");
      w.name = j.getStr("name"); w.tokenHash = j.getStr("tokenHash");
      w.createdBy = j.getStr("createdBy"); w.created = j.getInt("created");
      if (!w.id.empty()) db.webhooks.push_back(w);
    }
  return !db.users.empty();
}

static const char* SCHEMA_SQL = R"SQL(
CREATE TABLE IF NOT EXISTS meta(`key` TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, username_index TEXT NOT NULL,
  username_enc TEXT NOT NULL, display_name_enc TEXT NOT NULL,
  email_enc TEXT NOT NULL, bio_enc TEXT NOT NULL, status_enc TEXT NOT NULL,
  pronouns_enc TEXT NOT NULL, links_enc TEXT NOT NULL,
  salt TEXT NOT NULL, pass_hash TEXT NOT NULL, iterations INTEGER NOT NULL,
  bot INTEGER NOT NULL, admin INTEGER NOT NULL, role TEXT NOT NULL,
  presence TEXT NOT NULL, banned INTEGER NOT NULL, timeout_until INTEGER NOT NULL,
  totp_secret_enc TEXT NOT NULL, totp_enabled INTEGER NOT NULL,
  timezone TEXT NOT NULL, dnd INTEGER NOT NULL, status_emoji TEXT NOT NULL,
  avatar_color TEXT NOT NULL, created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_index ON users(username_index);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
  csrf_hash TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS channels(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, topic TEXT NOT NULL,
  description TEXT NOT NULL, category TEXT NOT NULL,
  slow_mode_sec INTEGER NOT NULL, read_only INTEGER NOT NULL,
  created_by TEXT NOT NULL, created INTEGER NOT NULL,
  is_private INTEGER NOT NULL, archived INTEGER NOT NULL,
  members_set INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_channels_name ON channels(name);
CREATE TABLE IF NOT EXISTS channel_members(
  channel_id TEXT NOT NULL REFERENCES channels(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  PRIMARY KEY(channel_id, user_id));
CREATE INDEX IF NOT EXISTS idx_channel_members_user ON channel_members(user_id);
CREATE TABLE IF NOT EXISTS files(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, size INTEGER NOT NULL,
  type TEXT NOT NULL, stored_name TEXT NOT NULL,
  uploader_id TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_files_uploader ON files(uploader_id);
CREATE TABLE IF NOT EXISTS messages(
  id TEXT PRIMARY KEY, room TEXT NOT NULL, author_id TEXT NOT NULL,
  text_enc TEXT NOT NULL, ts INTEGER NOT NULL, parent_id TEXT NOT NULL,
  quote_id TEXT NOT NULL, edited INTEGER NOT NULL, deleted INTEGER NOT NULL,
  type TEXT NOT NULL, pinned INTEGER NOT NULL,
  forwarded_room TEXT NOT NULL, forwarded_author_enc TEXT NOT NULL,
  webhook_name_enc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_messages_room_ts ON messages(room, ts);
CREATE INDEX IF NOT EXISTS idx_messages_author ON messages(author_id);
CREATE INDEX IF NOT EXISTS idx_messages_parent ON messages(parent_id);
CREATE TABLE IF NOT EXISTS reactions(
  message_id TEXT NOT NULL REFERENCES messages(id), emoji TEXT NOT NULL,
  user_id TEXT NOT NULL, PRIMARY KEY(message_id, emoji, user_id));
CREATE TABLE IF NOT EXISTS message_attachments(
  message_id TEXT NOT NULL REFERENCES messages(id), idx INTEGER NOT NULL,
  file_id TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL,
  url TEXT NOT NULL, size INTEGER NOT NULL, image INTEGER NOT NULL,
  PRIMARY KEY(message_id, idx));
CREATE TABLE IF NOT EXISTS pins(
  message_id TEXT PRIMARY KEY REFERENCES messages(id));
CREATE TABLE IF NOT EXISTS message_seen(
  message_id TEXT NOT NULL REFERENCES messages(id), user_id TEXT NOT NULL,
  PRIMARY KEY(message_id, user_id));
CREATE TABLE IF NOT EXISTS message_history(
  message_id TEXT NOT NULL REFERENCES messages(id), idx INTEGER NOT NULL,
  ts INTEGER NOT NULL, text_enc TEXT NOT NULL,
  PRIMARY KEY(message_id, idx));
CREATE TABLE IF NOT EXISTS polls(
  message_id TEXT PRIMARY KEY REFERENCES messages(id),
  question_enc TEXT NOT NULL, anonymous INTEGER NOT NULL,
  multiple INTEGER NOT NULL, closed INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS poll_options(
  message_id TEXT NOT NULL REFERENCES messages(id), idx INTEGER NOT NULL,
  text TEXT NOT NULL, PRIMARY KEY(message_id, idx));
CREATE TABLE IF NOT EXISTS poll_votes(
  message_id TEXT NOT NULL REFERENCES messages(id),
  option_idx INTEGER NOT NULL, user_id TEXT NOT NULL,
  PRIMARY KEY(message_id, option_idx, user_id));
CREATE TABLE IF NOT EXISTS saved_messages(
  user_id TEXT NOT NULL, message_id TEXT NOT NULL, idx INTEGER NOT NULL,
  PRIMARY KEY(user_id, message_id));
CREATE TABLE IF NOT EXISTS reads(
  user_id TEXT NOT NULL, room TEXT NOT NULL, ts INTEGER NOT NULL,
  PRIMARY KEY(user_id, room));
CREATE TABLE IF NOT EXISTS reminders(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, message_id TEXT NOT NULL,
  room TEXT NOT NULL, text_enc TEXT NOT NULL, fire_at INTEGER NOT NULL,
  repeat_sec INTEGER NOT NULL, done INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_reminders_user ON reminders(user_id, fire_at);
CREATE TABLE IF NOT EXISTS scheduled(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, room TEXT NOT NULL,
  text_enc TEXT NOT NULL, parent_id TEXT NOT NULL, quote_id TEXT NOT NULL,
  send_at INTEGER NOT NULL, repeat_sec INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_scheduled_send ON scheduled(send_at);
CREATE TABLE IF NOT EXISTS scheduled_attachments(
  scheduled_id TEXT NOT NULL REFERENCES scheduled(id), idx INTEGER NOT NULL,
  file_id TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL,
  url TEXT NOT NULL, size INTEGER NOT NULL, image INTEGER NOT NULL,
  PRIMARY KEY(scheduled_id, idx));
CREATE TABLE IF NOT EXISTS webhooks(
  id TEXT PRIMARY KEY, channel_id TEXT NOT NULL REFERENCES channels(id),
  name TEXT NOT NULL, token_hash TEXT NOT NULL,
  created_by TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  idx INTEGER PRIMARY KEY, ts INTEGER NOT NULL, event TEXT NOT NULL,
  detail_enc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS login_history(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, username_index TEXT NOT NULL,
  ip TEXT NOT NULL, ts INTEGER NOT NULL, ok INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_login_history_user ON login_history(user_id, ts);
CREATE TABLE IF NOT EXISTS blocks(
  user_id TEXT NOT NULL, target_id TEXT NOT NULL,
  PRIMARY KEY(user_id, target_id));
CREATE TABLE IF NOT EXISTS user_mutes(
  user_id TEXT NOT NULL, target_id TEXT NOT NULL,
  PRIMARY KEY(user_id, target_id));
CREATE TABLE IF NOT EXISTS drafts(
  user_id TEXT NOT NULL, room TEXT NOT NULL, text_enc TEXT NOT NULL,
  updated INTEGER NOT NULL, PRIMARY KEY(user_id, room));
CREATE TABLE IF NOT EXISTS room_prefs(
  user_id TEXT NOT NULL, room TEXT NOT NULL, muted INTEGER NOT NULL,
  notify_level TEXT NOT NULL, starred INTEGER NOT NULL,
  PRIMARY KEY(user_id, room));
CREATE TABLE IF NOT EXISTS thread_follows(
  user_id TEXT NOT NULL, message_id TEXT NOT NULL,
  PRIMARY KEY(user_id, message_id));
CREATE TABLE IF NOT EXISTS invites(
  code TEXT PRIMARY KEY, channel_id TEXT NOT NULL REFERENCES channels(id),
  created_by TEXT NOT NULL, max_uses INTEGER NOT NULL, uses INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS workspace(
  id INTEGER PRIMARY KEY CHECK(id = 1), name TEXT NOT NULL,
  icon TEXT NOT NULL, welcome_message TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS commands(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, response TEXT NOT NULL,
  created_by TEXT NOT NULL, created INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_commands_name ON commands(name);
CREATE TABLE IF NOT EXISTS autoreplies(
  id TEXT PRIMARY KEY, keyword TEXT NOT NULL, response TEXT NOT NULL,
  created_by TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS keyword_alerts(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, keyword TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_keyword_alerts_user ON keyword_alerts(user_id);
CREATE TABLE IF NOT EXISTS canvas(
  channel_id TEXT PRIMARY KEY REFERENCES channels(id), text_enc TEXT NOT NULL,
  editor_id TEXT NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tasks(
  id TEXT PRIMARY KEY, channel_id TEXT NOT NULL REFERENCES channels(id),
  title TEXT NOT NULL, assignee_id TEXT NOT NULL, due_at INTEGER NOT NULL,
  done INTEGER NOT NULL, created_by TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_tasks_channel ON tasks(channel_id);
CREATE TABLE IF NOT EXISTS events(
  id TEXT PRIMARY KEY, channel_id TEXT NOT NULL REFERENCES channels(id),
  title TEXT NOT NULL, starts_at INTEGER NOT NULL, description TEXT NOT NULL,
  created_by TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_events_channel ON events(channel_id);
CREATE TABLE IF NOT EXISTS event_rsvps(
  event_id TEXT NOT NULL REFERENCES events(id), user_id TEXT NOT NULL,
  going TEXT NOT NULL, PRIMARY KEY(event_id, user_id));
CREATE TABLE IF NOT EXISTS bookmarks(
  id TEXT PRIMARY KEY, channel_id TEXT NOT NULL REFERENCES channels(id),
  label TEXT NOT NULL, url TEXT NOT NULL,
  created_by TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS custom_emoji(
  name TEXT PRIMARY KEY, file_id TEXT NOT NULL,
  created_by TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS saved_searches(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, q TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS word_filter(word TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS extras(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, owner_id TEXT NOT NULL,
  room TEXT NOT NULL, target_id TEXT NOT NULL, data_enc TEXT NOT NULL,
  created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_extras_kind_owner ON extras(kind, owner_id);
CREATE INDEX IF NOT EXISTS idx_extras_kind_room ON extras(kind, room);
CREATE INDEX IF NOT EXISTS idx_extras_owner ON extras(owner_id);
)SQL";

// Same tables for MySQL/MariaDB. Key columns are VARCHAR(191) so they can
// be indexed under utf8mb4, long encrypted text is LONGTEXT, and the
// binary collation keeps name uniqueness case sensitive like SQLite.
static const char* MYSQL_SCHEMA_SQL = R"SQL(
CREATE TABLE IF NOT EXISTS meta(`key` VARCHAR(191) PRIMARY KEY, value LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS users(
  id VARCHAR(191) PRIMARY KEY, username_index VARCHAR(191) NOT NULL,
  username_enc LONGTEXT NOT NULL, display_name_enc LONGTEXT NOT NULL,
  email_enc LONGTEXT NOT NULL, bio_enc LONGTEXT NOT NULL, status_enc LONGTEXT NOT NULL,
  pronouns_enc LONGTEXT NOT NULL, links_enc LONGTEXT NOT NULL,
  salt VARCHAR(191) NOT NULL, pass_hash VARCHAR(191) NOT NULL, iterations BIGINT NOT NULL,
  bot BIGINT NOT NULL, admin BIGINT NOT NULL, role VARCHAR(512) NOT NULL,
  presence VARCHAR(512) NOT NULL, banned BIGINT NOT NULL, timeout_until BIGINT NOT NULL,
  totp_secret_enc LONGTEXT NOT NULL, totp_enabled BIGINT NOT NULL,
  timezone VARCHAR(512) NOT NULL, dnd BIGINT NOT NULL, status_emoji VARCHAR(512) NOT NULL,
  avatar_color VARCHAR(512) NOT NULL, created BIGINT NOT NULL, last_seen BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_index ON users(username_index);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL REFERENCES users(id),
  csrf_hash VARCHAR(191) NOT NULL, expires BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS channels(
  id VARCHAR(191) PRIMARY KEY, name VARCHAR(191) NOT NULL, topic LONGTEXT NOT NULL,
  description LONGTEXT NOT NULL, category VARCHAR(512) NOT NULL,
  slow_mode_sec BIGINT NOT NULL, read_only BIGINT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL,
  is_private BIGINT NOT NULL, archived BIGINT NOT NULL,
  members_set BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE UNIQUE INDEX IF NOT EXISTS idx_channels_name ON channels(name);
CREATE TABLE IF NOT EXISTS channel_members(
  channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  user_id VARCHAR(191) NOT NULL REFERENCES users(id),
  PRIMARY KEY(channel_id, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_channel_members_user ON channel_members(user_id);
CREATE TABLE IF NOT EXISTS files(
  id VARCHAR(191) PRIMARY KEY, name VARCHAR(512) NOT NULL, size BIGINT NOT NULL,
  type VARCHAR(512) NOT NULL, stored_name VARCHAR(512) NOT NULL,
  uploader_id VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_files_uploader ON files(uploader_id);
CREATE TABLE IF NOT EXISTS messages(
  id VARCHAR(191) PRIMARY KEY, room VARCHAR(191) NOT NULL, author_id VARCHAR(191) NOT NULL,
  text_enc LONGTEXT NOT NULL, ts BIGINT NOT NULL, parent_id VARCHAR(191) NOT NULL,
  quote_id VARCHAR(191) NOT NULL, edited BIGINT NOT NULL, deleted BIGINT NOT NULL,
  type VARCHAR(512) NOT NULL, pinned BIGINT NOT NULL,
  forwarded_room VARCHAR(191) NOT NULL, forwarded_author_enc LONGTEXT NOT NULL,
  webhook_name_enc LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_messages_room_ts ON messages(room, ts);
CREATE INDEX IF NOT EXISTS idx_messages_author ON messages(author_id);
CREATE INDEX IF NOT EXISTS idx_messages_parent ON messages(parent_id);
CREATE TABLE IF NOT EXISTS reactions(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), emoji VARCHAR(191) NOT NULL,
  user_id VARCHAR(191) NOT NULL, PRIMARY KEY(message_id, emoji, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS message_attachments(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), idx BIGINT NOT NULL,
  file_id VARCHAR(191) NOT NULL, name VARCHAR(512) NOT NULL, type VARCHAR(512) NOT NULL,
  url LONGTEXT NOT NULL, size BIGINT NOT NULL, image BIGINT NOT NULL,
  PRIMARY KEY(message_id, idx)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS pins(
  message_id VARCHAR(191) PRIMARY KEY REFERENCES messages(id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS message_seen(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), user_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(message_id, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS message_history(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), idx BIGINT NOT NULL,
  ts BIGINT NOT NULL, text_enc LONGTEXT NOT NULL,
  PRIMARY KEY(message_id, idx)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS polls(
  message_id VARCHAR(191) PRIMARY KEY REFERENCES messages(id),
  question_enc LONGTEXT NOT NULL, anonymous BIGINT NOT NULL,
  multiple BIGINT NOT NULL, closed BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS poll_options(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), idx BIGINT NOT NULL,
  text LONGTEXT NOT NULL, PRIMARY KEY(message_id, idx)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS poll_votes(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id),
  option_idx BIGINT NOT NULL, user_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(message_id, option_idx, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS saved_messages(
  user_id VARCHAR(191) NOT NULL, message_id VARCHAR(191) NOT NULL, idx BIGINT NOT NULL,
  PRIMARY KEY(user_id, message_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS `reads`(
  user_id VARCHAR(191) NOT NULL, room VARCHAR(191) NOT NULL, ts BIGINT NOT NULL,
  PRIMARY KEY(user_id, room)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS reminders(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, message_id VARCHAR(191) NOT NULL,
  room VARCHAR(191) NOT NULL, text_enc LONGTEXT NOT NULL, fire_at BIGINT NOT NULL,
  repeat_sec BIGINT NOT NULL, done BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_reminders_user ON reminders(user_id, fire_at);
CREATE TABLE IF NOT EXISTS scheduled(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, room VARCHAR(191) NOT NULL,
  text_enc LONGTEXT NOT NULL, parent_id VARCHAR(191) NOT NULL, quote_id VARCHAR(191) NOT NULL,
  send_at BIGINT NOT NULL, repeat_sec BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_scheduled_send ON scheduled(send_at);
CREATE TABLE IF NOT EXISTS scheduled_attachments(
  scheduled_id VARCHAR(191) NOT NULL REFERENCES scheduled(id), idx BIGINT NOT NULL,
  file_id VARCHAR(191) NOT NULL, name VARCHAR(512) NOT NULL, type VARCHAR(512) NOT NULL,
  url LONGTEXT NOT NULL, size BIGINT NOT NULL, image BIGINT NOT NULL,
  PRIMARY KEY(scheduled_id, idx)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS webhooks(
  id VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  name VARCHAR(191) NOT NULL, token_hash VARCHAR(191) NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS audit(
  idx BIGINT PRIMARY KEY, ts BIGINT NOT NULL, event VARCHAR(512) NOT NULL,
  detail_enc LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS login_history(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, username_index VARCHAR(191) NOT NULL,
  ip VARCHAR(512) NOT NULL, ts BIGINT NOT NULL, ok BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_login_history_user ON login_history(user_id, ts);
CREATE TABLE IF NOT EXISTS blocks(
  user_id VARCHAR(191) NOT NULL, target_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(user_id, target_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS user_mutes(
  user_id VARCHAR(191) NOT NULL, target_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(user_id, target_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS drafts(
  user_id VARCHAR(191) NOT NULL, room VARCHAR(191) NOT NULL, text_enc LONGTEXT NOT NULL,
  updated BIGINT NOT NULL, PRIMARY KEY(user_id, room)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS room_prefs(
  user_id VARCHAR(191) NOT NULL, room VARCHAR(191) NOT NULL, muted BIGINT NOT NULL,
  notify_level VARCHAR(512) NOT NULL, starred BIGINT NOT NULL,
  PRIMARY KEY(user_id, room)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS thread_follows(
  user_id VARCHAR(191) NOT NULL, message_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(user_id, message_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS invites(
  code VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  created_by VARCHAR(191) NOT NULL, max_uses BIGINT NOT NULL, uses BIGINT NOT NULL,
  expires_at BIGINT NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS workspace(
  id BIGINT PRIMARY KEY CHECK(id = 1), name VARCHAR(191) NOT NULL,
  icon LONGTEXT NOT NULL, welcome_message LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS commands(
  id VARCHAR(191) PRIMARY KEY, name VARCHAR(191) NOT NULL, response LONGTEXT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE UNIQUE INDEX IF NOT EXISTS idx_commands_name ON commands(name);
CREATE TABLE IF NOT EXISTS autoreplies(
  id VARCHAR(191) PRIMARY KEY, keyword VARCHAR(512) NOT NULL, response LONGTEXT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS keyword_alerts(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, keyword VARCHAR(512) NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_keyword_alerts_user ON keyword_alerts(user_id);
CREATE TABLE IF NOT EXISTS canvas(
  channel_id VARCHAR(191) PRIMARY KEY REFERENCES channels(id), text_enc LONGTEXT NOT NULL,
  editor_id VARCHAR(191) NOT NULL, updated BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS tasks(
  id VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  title VARCHAR(512) NOT NULL, assignee_id VARCHAR(191) NOT NULL, due_at BIGINT NOT NULL,
  done BIGINT NOT NULL, created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_tasks_channel ON tasks(channel_id);
CREATE TABLE IF NOT EXISTS events(
  id VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  title VARCHAR(512) NOT NULL, starts_at BIGINT NOT NULL, description LONGTEXT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_events_channel ON events(channel_id);
CREATE TABLE IF NOT EXISTS event_rsvps(
  event_id VARCHAR(191) NOT NULL REFERENCES events(id), user_id VARCHAR(191) NOT NULL,
  going VARCHAR(512) NOT NULL, PRIMARY KEY(event_id, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS bookmarks(
  id VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  label VARCHAR(512) NOT NULL, url LONGTEXT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS custom_emoji(
  name VARCHAR(191) PRIMARY KEY, file_id VARCHAR(191) NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS saved_searches(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, q LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS word_filter(word VARCHAR(191) PRIMARY KEY) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS extras(
  id VARCHAR(191) PRIMARY KEY, kind VARCHAR(512) NOT NULL, owner_id VARCHAR(191) NOT NULL,
  room VARCHAR(191) NOT NULL, target_id VARCHAR(191) NOT NULL, data_enc LONGTEXT NOT NULL,
  created BIGINT NOT NULL, updated BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_extras_kind_owner ON extras(kind, owner_id);
CREATE INDEX IF NOT EXISTS idx_extras_kind_room ON extras(kind, room);
CREATE INDEX IF NOT EXISTS idx_extras_owner ON extras(owner_id);
)SQL";

// Caller holds g_dbMutex. Syncs the whole in-memory model to SQL in one
// transaction, prepared statements only.
static bool saveDbLocked() {
  if (!dbOpen()) return false;
  if (!sqlExec("BEGIN IMMEDIATE")) return false;
  bool ok = true;
  auto del = [&](const char* table) {
    std::string sql = std::string("DELETE FROM ") + table;
    ok = sqlExec(sql.c_str()) && ok;
  };
  // Children first so foreign keys stay happy.
  for (const char* t : {"poll_votes", "poll_options", "polls", "reactions",
                        "message_attachments", "message_seen", "message_history",
                        "pins", "saved_messages", "scheduled_attachments",
                        "event_rsvps", "channel_members", "sessions", "reads",
                        "reminders", "scheduled", "webhooks", "invites",
                        "canvas", "tasks", "events", "bookmarks", "drafts",
                        "room_prefs", "thread_follows", "blocks", "user_mutes",
                        "keyword_alerts", "saved_searches", "login_history",
                        "commands", "autoreplies", "custom_emoji", "word_filter", "extras",
                        "audit", "workspace", "messages", "files", "channels",
                        "users", "meta"})
    del(t);
  auto run = [&](const char* sql, auto bindFn) {
    if (!ok) return;
    Stmt st(sql);
    if (!st.ok()) { ok = false; return; }
    bindFn(st);
    if (!st.stepDone()) ok = false;
  };
  run("INSERT INTO meta(`key`,value) VALUES(?1,?2)", [&](Stmt& st) {
    st.bind(1, "verifier"); st.bind(2, encryptField("hacko-ok"));
  });
  run("INSERT INTO meta(`key`,value) VALUES(?1,?2)", [&](Stmt& st) {
    st.bind(1, "schema"); st.bind(2, "1");
  });
  run("INSERT INTO meta(`key`,value) VALUES(?1,?2)", [&](Stmt& st) {
    st.bind(1, "wrapped_data_key"); st.bind(2, g_wrappedDataKey);
  });
  run("INSERT INTO meta(`key`,value) VALUES(?1,?2)", [&](Stmt& st) {
    st.bind(1, "key_version");
    st.bind(2, std::to_string(g_keyVersion));
  });
  for (auto& u : g_db.users) {
    std::string lower = u.username;
    for (auto& c : lower) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    run("INSERT INTO users VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,"
        "?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26)",
        [&](Stmt& st) {
          st.bind(1, u.id); st.bind(2, usernameIndex(lower));
          st.bind(3, encryptField(u.username));
          st.bind(4, encryptField(u.displayName));
          st.bind(5, encryptField(u.email));
          st.bind(6, encryptField(u.bio));
          st.bind(7, encryptField(u.status));
          st.bind(8, encryptField(u.pronouns));
          st.bind(9, encryptField(jsonStringify(strListJson(u.links))));
          st.bind(10, u.saltHex); st.bind(11, u.hashHex);
          st.bind(12, u.iterations); st.bind(13, u.bot); st.bind(14, u.admin);
          st.bind(15, u.role); st.bind(16, u.presence); st.bind(17, u.banned);
          st.bind(18, u.timeoutUntil); st.bind(19, u.totpSecretEnc);
          st.bind(20, u.totpEnabled); st.bind(21, u.timezone);
          st.bind(22, u.dnd); st.bind(23, u.statusEmoji);
          st.bind(24, u.avatarColor); st.bind(25, u.created);
          st.bind(26, u.lastSeen);
        });
    for (size_t i = 0; i < u.savedMessageIds.size(); i++)
      run("INSERT OR IGNORE INTO saved_messages VALUES(?1,?2,?3)",
          [&](Stmt& st) {
            st.bind(1, u.id); st.bind(2, u.savedMessageIds[i]);
            st.bind(3, static_cast<long long>(i));
          });
  }
  for (auto& kv : g_db.sessions)
    run("INSERT INTO sessions VALUES(?1,?2,?3,?4)", [&](Stmt& st) {
      st.bind(1, kv.first); st.bind(2, kv.second.userId);
      st.bind(3, kv.second.csrfHash); st.bind(4, kv.second.expires);
    });
  for (auto& c : g_db.channels) {
    run("INSERT INTO channels VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        [&](Stmt& st) {
          st.bind(1, c.id); st.bind(2, c.name); st.bind(3, c.topic);
          st.bind(4, c.description); st.bind(5, c.category);
          st.bind(6, c.slowModeSec); st.bind(7, c.readOnly);
          st.bind(8, c.createdBy); st.bind(9, c.created);
          st.bind(10, c.isPrivate); st.bind(11, c.archived);
          st.bind(12, c.membersSet);
        });
    for (auto& member : c.members)
      run("INSERT OR IGNORE INTO channel_members VALUES(?1,?2)",
          [&](Stmt& st) { st.bind(1, c.id); st.bind(2, member); });
  }
  for (auto& f : g_db.files)
    run("INSERT INTO files VALUES(?1,?2,?3,?4,?5,?6,?7)", [&](Stmt& st) {
      st.bind(1, f.id); st.bind(2, f.name); st.bind(3, f.size);
      st.bind(4, f.type); st.bind(5, f.storedName);
      st.bind(6, f.uploaderId); st.bind(7, f.created);
    });
  for (auto& m : g_db.messages) {
    run("INSERT INTO messages VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        [&](Stmt& st) {
          st.bind(1, m.id); st.bind(2, m.room); st.bind(3, m.authorId);
          st.bind(4, encryptField(m.deleted ? "" : m.text));
          st.bind(5, m.ts); st.bind(6, m.parentId); st.bind(7, m.quoteId);
          st.bind(8, m.edited); st.bind(9, m.deleted); st.bind(10, m.type);
          st.bind(11, m.pinned);
          st.bind(12, m.hasForward ? m.forwardedRoom : "");
          st.bind(13, encryptField(m.hasForward ? m.forwardedAuthor : ""));
          st.bind(14, encryptField(m.webhookName));
        });
    for (auto& kv : m.reactions)
      for (auto& uid : kv.second)
        run("INSERT OR IGNORE INTO reactions VALUES(?1,?2,?3)",
            [&](Stmt& st) { st.bind(1, m.id); st.bind(2, kv.first); st.bind(3, uid); });
    for (size_t i = 0; i < m.attachments.size(); i++) {
      auto& a = m.attachments[i];
      run("INSERT INTO message_attachments VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
          [&](Stmt& st) {
            st.bind(1, m.id); st.bind(2, static_cast<long long>(i));
            st.bind(3, a.id); st.bind(4, a.name); st.bind(5, a.type);
            st.bind(6, a.url); st.bind(7, a.size); st.bind(8, a.image);
          });
    }
    if (m.pinned)
      run("INSERT OR IGNORE INTO pins VALUES(?1)",
          [&](Stmt& st) { st.bind(1, m.id); });
    for (auto& uid : m.seenBy)
      run("INSERT OR IGNORE INTO message_seen VALUES(?1,?2)",
          [&](Stmt& st) { st.bind(1, m.id); st.bind(2, uid); });
    for (size_t i = 0; i < m.editHistory.size(); i++)
      run("INSERT INTO message_history VALUES(?1,?2,?3,?4)", [&](Stmt& st) {
        st.bind(1, m.id); st.bind(2, static_cast<long long>(i));
        st.bind(3, m.editHistory[i].first);
        st.bind(4, encryptField(m.editHistory[i].second));
      });
    if (m.type == "poll") {
      run("INSERT INTO polls VALUES(?1,?2,?3,?4,?5)", [&](Stmt& st) {
        st.bind(1, m.id); st.bind(2, encryptField(m.pollQuestion));
        st.bind(3, m.pollAnonymous); st.bind(4, m.pollMultiple);
        st.bind(5, m.pollClosed);
      });
      for (size_t i = 0; i < m.pollOptions.size(); i++) {
        run("INSERT INTO poll_options VALUES(?1,?2,?3)", [&](Stmt& st) {
          st.bind(1, m.id); st.bind(2, static_cast<long long>(i));
          st.bind(3, m.pollOptions[i].text);
        });
        for (auto& uid : m.pollOptions[i].votes)
          run("INSERT OR IGNORE INTO poll_votes VALUES(?1,?2,?3)",
              [&](Stmt& st) {
                st.bind(1, m.id); st.bind(2, static_cast<long long>(i));
                st.bind(3, uid);
              });
      }
    }
  }
  for (auto& kv : g_db.reads)
    for (auto& r : kv.second)
      run("INSERT INTO reads VALUES(?1,?2,?3)", [&](Stmt& st) {
        st.bind(1, kv.first); st.bind(2, r.first); st.bind(3, r.second);
      });
  for (auto& r : g_db.reminders)
    run("INSERT INTO reminders VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        [&](Stmt& st) {
          st.bind(1, r.id); st.bind(2, r.userId); st.bind(3, r.messageId);
          st.bind(4, r.room); st.bind(5, encryptField(r.text));
          st.bind(6, r.fireAt); st.bind(7, r.repeatSec); st.bind(8, r.done);
        });
  for (auto& s : g_db.scheduled) {
    run("INSERT INTO scheduled VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        [&](Stmt& st) {
          st.bind(1, s.id); st.bind(2, s.userId); st.bind(3, s.room);
          st.bind(4, encryptField(s.text)); st.bind(5, s.parentId);
          st.bind(6, s.quoteId); st.bind(7, s.sendAt); st.bind(8, s.repeatSec);
        });
    for (size_t i = 0; i < s.attachments.size(); i++) {
      auto& a = s.attachments[i];
      run("INSERT INTO scheduled_attachments VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
          [&](Stmt& st) {
            st.bind(1, s.id); st.bind(2, static_cast<long long>(i));
            st.bind(3, a.id); st.bind(4, a.name); st.bind(5, a.type);
            st.bind(6, a.url); st.bind(7, a.size); st.bind(8, a.image);
          });
    }
  }
  for (auto& w : g_db.webhooks)
    run("INSERT INTO webhooks VALUES(?1,?2,?3,?4,?5,?6)", [&](Stmt& st) {
      st.bind(1, w.id); st.bind(2, w.channelId); st.bind(3, w.name);
      st.bind(4, w.tokenHash); st.bind(5, w.createdBy); st.bind(6, w.created);
    });
  {
    long long idx = 0;
    for (auto& e : g_auditRing)
      run("INSERT INTO audit VALUES(?1,?2,?3,?4)", [&](Stmt& st) {
        st.bind(1, idx++); st.bind(2, e.ts); st.bind(3, e.event);
        st.bind(4, encryptField(e.detail));
      });
  }
  for (auto& h : g_db.loginHistory)
    run("INSERT INTO login_history VALUES(?1,?2,?3,?4,?5,?6)", [&](Stmt& st) {
      st.bind(1, h.id); st.bind(2, h.userId); st.bind(3, h.usernameIdx);
      st.bind(4, h.ip); st.bind(5, h.ts); st.bind(6, h.ok);
    });
  for (auto& p : g_db.blocks)
    run("INSERT OR IGNORE INTO blocks VALUES(?1,?2)",
        [&](Stmt& st) { st.bind(1, p.userId); st.bind(2, p.targetId); });
  for (auto& p : g_db.userMutes)
    run("INSERT OR IGNORE INTO user_mutes VALUES(?1,?2)",
        [&](Stmt& st) { st.bind(1, p.userId); st.bind(2, p.targetId); });
  for (auto& d : g_db.drafts)
    run("INSERT INTO drafts VALUES(?1,?2,?3,?4)", [&](Stmt& st) {
      st.bind(1, d.userId); st.bind(2, d.room);
      st.bind(3, encryptField(d.text)); st.bind(4, d.updated);
    });
  for (auto& p : g_db.roomPrefs)
    run("INSERT INTO room_prefs VALUES(?1,?2,?3,?4,?5)", [&](Stmt& st) {
      st.bind(1, p.userId); st.bind(2, p.room); st.bind(3, p.muted);
      st.bind(4, p.notifyLevel); st.bind(5, p.starred);
    });
  for (auto& f : g_db.threadFollows)
    run("INSERT OR IGNORE INTO thread_follows VALUES(?1,?2)",
        [&](Stmt& st) { st.bind(1, f.userId); st.bind(2, f.messageId); });
  for (auto& i : g_db.invites) {
    // Workspace invites have no channel; the invites table requires
    // one (FK), so they persist as synthetic extras below instead.
    if (i.channelId.empty()) continue;
    run("INSERT INTO invites VALUES(?1,?2,?3,?4,?5,?6,?7)", [&](Stmt& st) {
      st.bind(1, i.code); st.bind(2, i.channelId); st.bind(3, i.createdBy);
      st.bind(4, i.maxUses); st.bind(5, i.uses); st.bind(6, i.expiresAt);
      st.bind(7, i.created);
    });
  }
  run("INSERT INTO workspace VALUES(1,?1,?2,?3)", [&](Stmt& st) {
    st.bind(1, g_db.workspaceName); st.bind(2, g_db.workspaceIcon);
    st.bind(3, g_db.workspaceWelcome);
  });
  for (auto& c : g_db.commands)
    run("INSERT INTO commands VALUES(?1,?2,?3,?4,?5)", [&](Stmt& st) {
      st.bind(1, c.id); st.bind(2, c.name); st.bind(3, c.response);
      st.bind(4, c.createdBy); st.bind(5, c.created);
    });
  for (auto& a : g_db.autoreplies)
    run("INSERT INTO autoreplies VALUES(?1,?2,?3,?4,?5)", [&](Stmt& st) {
      st.bind(1, a.id); st.bind(2, a.keyword); st.bind(3, a.response);
      st.bind(4, a.createdBy); st.bind(5, a.created);
    });
  for (auto& k : g_db.keywordAlerts)
    run("INSERT INTO keyword_alerts VALUES(?1,?2,?3)", [&](Stmt& st) {
      st.bind(1, k.id); st.bind(2, k.userId); st.bind(3, k.keyword);
    });
  for (auto& c : g_db.canvases)
    run("INSERT INTO canvas VALUES(?1,?2,?3,?4)", [&](Stmt& st) {
      st.bind(1, c.channelId); st.bind(2, encryptField(c.text));
      st.bind(3, c.editorId); st.bind(4, c.updated);
    });
  for (auto& t : g_db.tasks)
    run("INSERT INTO tasks VALUES(?1,?2,?3,?4,?5,?6,?7,?8)", [&](Stmt& st) {
      st.bind(1, t.id); st.bind(2, t.channelId); st.bind(3, t.title);
      st.bind(4, t.assigneeId); st.bind(5, t.dueAt); st.bind(6, t.done);
      st.bind(7, t.createdBy); st.bind(8, t.created);
    });
  for (auto& e : g_db.events) {
    run("INSERT INTO events VALUES(?1,?2,?3,?4,?5,?6,?7)", [&](Stmt& st) {
      st.bind(1, e.id); st.bind(2, e.channelId); st.bind(3, e.title);
      st.bind(4, e.startsAt); st.bind(5, e.description);
      st.bind(6, e.createdBy); st.bind(7, e.created);
    });
    for (auto& kv : e.rsvps)
      run("INSERT INTO event_rsvps VALUES(?1,?2,?3)", [&](Stmt& st) {
        st.bind(1, e.id); st.bind(2, kv.first); st.bind(3, kv.second);
      });
  }
  for (auto& b : g_db.bookmarks)
    run("INSERT INTO bookmarks VALUES(?1,?2,?3,?4,?5,?6)", [&](Stmt& st) {
      st.bind(1, b.id); st.bind(2, b.channelId); st.bind(3, b.label);
      st.bind(4, b.url); st.bind(5, b.createdBy); st.bind(6, b.created);
    });
  for (auto& e : g_db.emoji)
    run("INSERT INTO custom_emoji VALUES(?1,?2,?3,?4)", [&](Stmt& st) {
      st.bind(1, e.name); st.bind(2, e.fileId);
      st.bind(3, e.createdBy); st.bind(4, e.created);
    });
  for (auto& s : g_db.savedSearches)
    run("INSERT INTO saved_searches VALUES(?1,?2,?3)", [&](Stmt& st) {
      st.bind(1, s.id); st.bind(2, s.userId); st.bind(3, s.q);
    });
  for (auto& w : g_db.wordFilter)
    run("INSERT OR IGNORE INTO word_filter VALUES(?1)",
        [&](Stmt& st) { st.bind(1, w); });
  for (auto& e : g_db.extras)
    run("INSERT INTO extras VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        [&](Stmt& st) {
          st.bind(1, e.id); st.bind(2, e.kind); st.bind(3, e.ownerId);
          st.bind(4, e.room); st.bind(5, e.targetId);
          st.bind(6, encryptField(e.dataJson));
          st.bind(7, e.created); st.bind(8, e.updated);
        });
  for (auto& i : g_db.invites) {
    if (!i.channelId.empty()) continue;
    Json data = Json::object();
    data.set("code", Json::string(i.code));
    data.set("orgId", Json::string(i.orgId));
    data.set("maxUses", Json::number(static_cast<double>(i.maxUses)));
    data.set("uses", Json::number(static_cast<double>(i.uses)));
    data.set("expiresAt", Json::number(static_cast<double>(i.expiresAt)));
    std::string dataJson = jsonStringify(data);
    run("INSERT INTO extras VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        [&](Stmt& st) {
          st.bind(1, "wsinvite:" + i.code);
          st.bind(2, "workspace_invite");
          st.bind(3, i.createdBy);
          st.bind(4, "");
          st.bind(5, i.code);
          st.bind(6, encryptField(dataJson));
          st.bind(7, i.created);
          st.bind(8, i.created);
        });
  }
  if (!ok) {
    sqlExec("ROLLBACK");
    std::cerr << "[hacko] could not save database\n";
    return false;
  }
  if (!sqlExec("COMMIT")) {
    sqlExec("ROLLBACK");
    return false;
  }
  if (!g_useMysql) chmod(g_dbPath.c_str(), 0600);
  return true;
}

// Fast path for new messages: insert only messages from fromIndex on
// plus the reader read row, one transaction. Caller holds db mutex.
// Falls back to full save on any failure. Other in memory changes
// made alongside (bot replies are messages, so covered) still land
// on the next full save.
static bool saveNewMessagesLocked(size_t fromIndex,
                                  const std::string& readerId,
                                  const std::string& room,
                                  long long readTs) {
  if (!dbOpen()) return false;
  if (fromIndex > g_db.messages.size()) return saveDbLocked();
  if (!sqlExec(g_useMysql ? "START TRANSACTION" : "BEGIN IMMEDIATE"))
    return saveDbLocked();
  bool ok = true;
  auto run = [&](const char* sql, auto bindFn) {
    if (!ok) return;
    Stmt st(sql);
    if (!st.ok()) { ok = false; return; }
    bindFn(st);
    if (!st.stepDone()) ok = false;
  };
  for (size_t i = fromIndex; i < g_db.messages.size(); i++) {
    const Message& m = g_db.messages[i];
    run("INSERT INTO messages VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,"
        "?10,?11,?12,?13,?14)",
        [&](Stmt& st) {
          st.bind(1, m.id); st.bind(2, m.room);
          st.bind(3, m.authorId);
          st.bind(4, encryptField(m.deleted ? "" : m.text));
          st.bind(5, m.ts); st.bind(6, m.parentId);
          st.bind(7, m.quoteId); st.bind(8, m.edited);
          st.bind(9, m.deleted); st.bind(10, m.type);
          st.bind(11, m.pinned);
          st.bind(12, m.hasForward ? m.forwardedRoom : "");
          st.bind(13, encryptField(
              m.hasForward ? m.forwardedAuthor : ""));
          st.bind(14, encryptField(m.webhookName));
        });
    for (auto& kv : m.reactions)
      for (auto& uid : kv.second)
        run("INSERT OR IGNORE INTO reactions VALUES(?1,?2,?3)",
            [&](Stmt& st) {
              st.bind(1, m.id); st.bind(2, kv.first);
              st.bind(3, uid);
            });
    for (size_t j = 0; j < m.attachments.size(); j++) {
      const auto& a = m.attachments[j];
      run("INSERT INTO message_attachments VALUES(?1,?2,?3,?4,?5,"
          "?6,?7,?8)",
          [&](Stmt& st) {
            st.bind(1, m.id);
            st.bind(2, static_cast<long long>(j));
            st.bind(3, a.id); st.bind(4, a.name);
            st.bind(5, a.type); st.bind(6, a.url);
            st.bind(7, a.size); st.bind(8, a.image);
          });
    }
    if (m.pinned)
      run("INSERT OR IGNORE INTO pins VALUES(?1)",
          [&](Stmt& st) { st.bind(1, m.id); });
    for (auto& uid : m.seenBy)
      run("INSERT OR IGNORE INTO message_seen VALUES(?1,?2)",
          [&](Stmt& st) { st.bind(1, m.id); st.bind(2, uid); });
    if (m.type == "poll") {
      run("INSERT INTO polls VALUES(?1,?2,?3,?4,?5)",
          [&](Stmt& st) {
            st.bind(1, m.id);
            st.bind(2, encryptField(m.pollQuestion));
            st.bind(3, m.pollAnonymous);
            st.bind(4, m.pollMultiple);
            st.bind(5, m.pollClosed);
          });
      for (size_t j = 0; j < m.pollOptions.size(); j++)
        run("INSERT INTO poll_options VALUES(?1,?2,?3)",
            [&](Stmt& st) {
              st.bind(1, m.id);
              st.bind(2, static_cast<long long>(j));
              st.bind(3, m.pollOptions[j].text);
            });
    }
  }
  if (!readerId.empty()) {
    run("DELETE FROM reads WHERE user_id=?1 AND room=?2",
        [&](Stmt& st) { st.bind(1, readerId); st.bind(2, room); });
    run("INSERT INTO reads VALUES(?1,?2,?3)",
        [&](Stmt& st) {
          st.bind(1, readerId); st.bind(2, room);
          st.bind(3, readTs);
        });
  }
  if (!ok) {
    sqlExec("ROLLBACK");
    return saveDbLocked();
  }
  if (!sqlExec("COMMIT")) {
    sqlExec("ROLLBACK");
    return saveDbLocked();
  }
  return true;
}

// Fast signup save: insert the new user, their sessions, the
// orgs extra, their own extras and workspace invite rows, then
// any welcome message. One transaction, fallback to full save.
// Caller holds db mutex.
static bool saveSignupLocked(const std::string& userId,
                             size_t messagesBefore) {
  const User* found = nullptr;
  for (auto& u : g_db.users) if (u.id == userId) found = &u;
  if (!found || !dbOpen()) return saveDbLocked();
  const User& u = *found;
  if (!sqlExec(g_useMysql ? "START TRANSACTION" : "BEGIN IMMEDIATE"))
    return saveDbLocked();
  bool ok = true;
  auto run = [&](const char* sql, auto bindFn) {
    if (!ok) return;
    Stmt st(sql);
    if (!st.ok()) { ok = false; return; }
    bindFn(st);
    if (!st.stepDone()) ok = false;
  };
  std::string lower = u.username;
  for (auto& c : lower) c = std::tolower((unsigned char)c);
  run("INSERT INTO users VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,"
      "?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,"
      "?24,?25,?26)",
      [&](Stmt& st) {
        st.bind(1, u.id); st.bind(2, usernameIndex(lower));
        st.bind(3, encryptField(u.username));
        st.bind(4, encryptField(u.displayName));
        st.bind(5, encryptField(u.email));
        st.bind(6, encryptField(u.bio));
        st.bind(7, encryptField(u.status));
        st.bind(8, encryptField(u.pronouns));
        st.bind(9, encryptField(jsonStringify(strListJson(u.links))));
        st.bind(10, u.saltHex); st.bind(11, u.hashHex);
        st.bind(12, u.iterations); st.bind(13, u.bot);
        st.bind(14, u.admin); st.bind(15, u.role);
        st.bind(16, u.presence); st.bind(17, u.banned);
        st.bind(18, u.timeoutUntil); st.bind(19, u.totpSecretEnc);
        st.bind(20, u.totpEnabled); st.bind(21, u.timezone);
        st.bind(22, u.dnd); st.bind(23, u.statusEmoji);
        st.bind(24, u.avatarColor); st.bind(25, u.created);
        st.bind(26, u.lastSeen);
      });
  for (auto& kv : g_db.sessions) {
    if (kv.second.userId != userId) continue;
    run("INSERT OR IGNORE INTO sessions VALUES(?1,?2,?3,?4)",
        [&](Stmt& st) {
          st.bind(1, kv.first); st.bind(2, kv.second.userId);
          st.bind(3, kv.second.csrfHash);
          st.bind(4, kv.second.expires);
        });
  }
  for (auto& e : g_db.extras) {
    bool mine = e.ownerId == userId ||
        (e.kind == "__kv" && (e.id == "orgs" ||
                              e.id == "channel_orgs"));
    if (!mine) continue;
    run("DELETE FROM extras WHERE id=?1 AND kind=?2",
        [&](Stmt& st) { st.bind(1, e.id); st.bind(2, e.kind); });
    run("INSERT INTO extras VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        [&](Stmt& st) {
          st.bind(1, e.id); st.bind(2, e.kind);
          st.bind(3, e.ownerId); st.bind(4, e.room);
          st.bind(5, e.targetId);
          st.bind(6, encryptField(e.dataJson));
          st.bind(7, e.created); st.bind(8, e.updated);
        });
  }
  for (auto& i : g_db.invites) {
    if (!i.channelId.empty()) continue;
    Json data = Json::object();
    data.set("code", Json::string(i.code));
    data.set("orgId", Json::string(i.orgId));
    data.set("maxUses", Json::number(static_cast<double>(i.maxUses)));
    data.set("uses", Json::number(static_cast<double>(i.uses)));
    data.set("expiresAt",
             Json::number(static_cast<double>(i.expiresAt)));
    std::string dataJson = jsonStringify(data);
    run("DELETE FROM extras WHERE id=?1",
        [&](Stmt& st) { st.bind(1, "wsinvite:" + i.code); });
    run("INSERT INTO extras VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        [&](Stmt& st) {
          st.bind(1, "wsinvite:" + i.code);
          st.bind(2, "workspace_invite");
          st.bind(3, i.createdBy); st.bind(4, "");
          st.bind(5, ""); st.bind(6, encryptField(dataJson));
          st.bind(7, i.created); st.bind(8, i.created);
        });
  }
  if (!ok) {
    sqlExec("ROLLBACK");
    return saveDbLocked();
  }
  if (!sqlExec("COMMIT")) {
    sqlExec("ROLLBACK");
    return saveDbLocked();
  }
  if (messagesBefore < g_db.messages.size())
    return saveNewMessagesLocked(messagesBefore, "", "", 0);
  return true;
}

// Fast channel join/leave save: rewrite that channel row and
// its member rows only, plus any welcome message.
static bool saveChannelMembersLocked(const std::string& channelId,
                                     size_t messagesBefore) {
  const Channel* found = nullptr;
  for (auto& c : g_db.channels) if (c.id == channelId) found = &c;
  if (!found || !dbOpen()) return saveDbLocked();
  const Channel& c = *found;
  if (!sqlExec(g_useMysql ? "START TRANSACTION" : "BEGIN IMMEDIATE"))
    return saveDbLocked();
  bool ok = true;
  auto run = [&](const char* sql, auto bindFn) {
    if (!ok) return;
    Stmt st(sql);
    if (!st.ok()) { ok = false; return; }
    bindFn(st);
    if (!st.stepDone()) ok = false;
  };
  run("DELETE FROM channel_members WHERE channel_id=?1",
      [&](Stmt& st) { st.bind(1, c.id); });
  run("DELETE FROM channels WHERE id=?1",
      [&](Stmt& st) { st.bind(1, c.id); });
  run("INSERT INTO channels VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,"
      "?10,?11,?12)",
      [&](Stmt& st) {
        st.bind(1, c.id); st.bind(2, c.name); st.bind(3, c.topic);
        st.bind(4, c.description); st.bind(5, c.category);
        st.bind(6, c.slowModeSec); st.bind(7, c.readOnly);
        st.bind(8, c.createdBy); st.bind(9, c.created);
        st.bind(10, c.isPrivate); st.bind(11, c.archived);
        st.bind(12, c.membersSet);
      });
  for (auto& member : c.members)
    run("INSERT OR IGNORE INTO channel_members VALUES(?1,?2)",
        [&](Stmt& st) { st.bind(1, c.id); st.bind(2, member); });
  if (!ok) {
    sqlExec("ROLLBACK");
    return saveDbLocked();
  }
  if (!sqlExec("COMMIT")) {
    sqlExec("ROLLBACK");
    return saveDbLocked();
  }
  if (messagesBefore < g_db.messages.size())
    return saveNewMessagesLocked(messagesBefore, "", "", 0);
  return true;
}

static std::string dbPathFor(const std::string& dataFile) {
  if (dataFile.size() > 5 &&
      dataFile.compare(dataFile.size() - 5, 5, ".json") == 0)
    return dataFile.substr(0, dataFile.size() - 5) + ".db";
  return dataFile;
}
static std::string dirOf(const std::string& path) {
  size_t slash = path.rfind('/');
  if (slash == std::string::npos) return ".";
  if (slash == 0) return "/";
  return path.substr(0, slash);
}
static bool readWholeFile(const std::string& path, std::string& out) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return false;
  std::stringstream ss;
  ss << in.rdbuf();
  out = ss.str();
  return true;
}

static bool loadFromSql() {
  bool ok = true;
  auto dec = [&](const std::string& stored, std::string& plain) {
    if (!decryptField(stored, plain)) ok = false;
  };
  {
    Stmt st("SELECT id,username_enc,display_name_enc,email_enc,bio_enc,"
            "status_enc,pronouns_enc,links_enc,salt,pass_hash,iterations,bot,"
            "admin,role,presence,banned,timeout_until,totp_secret_enc,"
            "totp_enabled,timezone,dnd,status_emoji,avatar_color,created,"
            "last_seen FROM users ORDER BY created, id");
    if (!st.ok()) return false;
    while (st.stepRow()) {
      User u;
      u.id = st.text(0);
      dec(st.text(1), u.username); dec(st.text(2), u.displayName);
      dec(st.text(3), u.email); dec(st.text(4), u.bio);
      dec(st.text(5), u.status); dec(st.text(6), u.pronouns);
      std::string linksJson;
      dec(st.text(7), linksJson);
      Json parsed;
      JsonParser parser(linksJson);
      if (!linksJson.empty() && parser.parse(parsed) && parsed.type == Json::Arr)
        for (auto& item : parsed.arr)
          if (item.type == Json::Str) u.links.push_back(item.str);
      u.saltHex = st.text(8); u.hashHex = st.text(9);
      u.iterations = static_cast<int>(st.integer(10));
      u.bot = st.boolean(11); u.admin = st.boolean(12);
      u.role = st.text(13); u.presence = st.text(14);
      u.banned = st.boolean(15); u.timeoutUntil = st.integer(16);
      u.totpSecretEnc = st.text(17); u.totpEnabled = st.boolean(18);
      u.timezone = st.text(19); u.dnd = st.boolean(20);
      u.statusEmoji = st.text(21); u.avatarColor = st.text(22);
      u.created = st.integer(23); u.lastSeen = st.integer(24);
      if (u.role.empty()) u.role = u.admin ? "admin" : "member";
      syncAdminFlag(u);
      g_db.users.push_back(u);
    }
  }
  if (!ok) return false;
  {
    Stmt st("SELECT user_id,message_id FROM saved_messages ORDER BY user_id,idx");
    while (st.ok() && st.stepRow())
      for (auto& u : g_db.users)
        if (u.id == st.text(0)) u.savedMessageIds.push_back(st.text(1));
  }
  {
    Stmt st("SELECT token_hash,user_id,csrf_hash,expires FROM sessions");
    while (st.ok() && st.stepRow()) {
      Session s;
      s.userId = st.text(1); s.csrfHash = st.text(2); s.expires = st.integer(3);
      if (s.expires > nowSec()) g_db.sessions[st.text(0)] = s;
    }
  }
  {
    Stmt st("SELECT id,name,topic,description,category,slow_mode_sec,"
            "read_only,created_by,created,is_private,archived,members_set "
            "FROM channels ORDER BY created, id");
    if (!st.ok()) return false;
    while (st.stepRow()) {
      Channel c;
      c.id = st.text(0); c.name = st.text(1); c.topic = st.text(2);
      c.description = st.text(3); c.category = st.text(4);
      c.slowModeSec = st.integer(5); c.readOnly = st.boolean(6);
      c.createdBy = st.text(7); c.created = st.integer(8);
      c.isPrivate = st.boolean(9); c.archived = st.boolean(10);
      c.membersSet = st.boolean(11);
      g_db.channels.push_back(c);
    }
    Stmt members("SELECT channel_id,user_id FROM channel_members");
    while (members.ok() && members.stepRow())
      for (auto& c : g_db.channels)
        if (c.id == members.text(0)) c.members.push_back(members.text(1));
  }
  {
    Stmt st("SELECT id,name,size,type,stored_name,uploader_id,created FROM files");
    while (st.ok() && st.stepRow()) {
      FileMeta f;
      f.id = st.text(0); f.name = st.text(1); f.size = st.integer(2);
      f.type = st.text(3); f.storedName = st.text(4);
      f.uploaderId = st.text(5); f.created = st.integer(6);
      g_db.files.push_back(f);
    }
  }
  {
    Stmt st("SELECT id,room,author_id,text_enc,ts,parent_id,quote_id,edited,"
            "deleted,type,pinned,forwarded_room,forwarded_author_enc,"
            "webhook_name_enc FROM messages ORDER BY ts, id");
    if (!st.ok()) return false;
    while (st.stepRow()) {
      Message m;
      m.id = st.text(0); m.room = st.text(1); m.authorId = st.text(2);
      dec(st.text(3), m.text);
      m.ts = st.integer(4); m.parentId = st.text(5); m.quoteId = st.text(6);
      m.edited = st.boolean(7); m.deleted = st.boolean(8);
      m.type = st.text(9); m.pinned = st.boolean(10);
      m.forwardedRoom = st.text(11);
      dec(st.text(12), m.forwardedAuthor);
      m.hasForward = !m.forwardedRoom.empty();
      dec(st.text(13), m.webhookName);
      g_db.messages.push_back(m);
    }
    if (!ok) return false;
    auto findMsg = [&](const std::string& id) -> Message* {
      for (auto& m : g_db.messages) if (m.id == id) return &m;
      return nullptr;
    };
    Stmt reactions("SELECT message_id,emoji,user_id FROM reactions");
    while (reactions.ok() && reactions.stepRow())
      if (Message* m = findMsg(reactions.text(0)))
        m->reactions[reactions.text(1)].push_back(reactions.text(2));
    Stmt atts("SELECT message_id,file_id,name,type,url,size,image "
              "FROM message_attachments ORDER BY message_id,idx");
    while (atts.ok() && atts.stepRow())
      if (Message* m = findMsg(atts.text(0))) {
        Attachment a;
        a.id = atts.text(1); a.name = atts.text(2); a.type = atts.text(3);
        a.url = atts.text(4); a.size = atts.integer(5); a.image = atts.boolean(6);
        m->attachments.push_back(a);
      }
    Stmt seen("SELECT message_id,user_id FROM message_seen");
    while (seen.ok() && seen.stepRow())
      if (Message* m = findMsg(seen.text(0))) m->seenBy.push_back(seen.text(1));
    Stmt hist("SELECT message_id,ts,text_enc FROM message_history "
              "ORDER BY message_id,idx");
    while (hist.ok() && hist.stepRow())
      if (Message* m = findMsg(hist.text(0))) {
        std::string text;
        dec(hist.text(2), text);
        m->editHistory.push_back({hist.integer(1), text});
      }
    Stmt polls("SELECT message_id,question_enc,anonymous,multiple,closed FROM polls");
    while (polls.ok() && polls.stepRow())
      if (Message* m = findMsg(polls.text(0))) {
        dec(polls.text(1), m->pollQuestion);
        m->pollAnonymous = polls.boolean(2);
        m->pollMultiple = polls.boolean(3);
        m->pollClosed = polls.boolean(4);
      }
    Stmt options("SELECT message_id,idx,text FROM poll_options ORDER BY message_id,idx");
    while (options.ok() && options.stepRow())
      if (Message* m = findMsg(options.text(0))) {
        long long idx = options.integer(1);
        if (idx >= static_cast<long long>(m->pollOptions.size()))
          m->pollOptions.resize(static_cast<size_t>(idx) + 1);
        m->pollOptions[static_cast<size_t>(idx)].text = options.text(2);
      }
    Stmt votes("SELECT message_id,option_idx,user_id FROM poll_votes");
    while (votes.ok() && votes.stepRow())
      if (Message* m = findMsg(votes.text(0))) {
        long long idx = votes.integer(1);
        if (idx >= 0 && idx < static_cast<long long>(m->pollOptions.size()))
          m->pollOptions[static_cast<size_t>(idx)].votes.push_back(votes.text(2));
      }
    if (!ok) return false;
  }
  {
    Stmt st("SELECT user_id,room,ts FROM reads");
    while (st.ok() && st.stepRow())
      g_db.reads[st.text(0)][st.text(1)] = st.integer(2);
  }
  {
    Stmt st("SELECT id,user_id,message_id,room,text_enc,fire_at,repeat_sec,done "
            "FROM reminders");
    while (st.ok() && st.stepRow()) {
      Reminder r;
      r.id = st.text(0); r.userId = st.text(1); r.messageId = st.text(2);
      r.room = st.text(3); dec(st.text(4), r.text);
      r.fireAt = st.integer(5); r.repeatSec = st.integer(6);
      r.done = st.boolean(7);
      g_db.reminders.push_back(r);
    }
  }
  {
    Stmt st("SELECT id,user_id,room,text_enc,parent_id,quote_id,send_at,"
            "repeat_sec FROM scheduled");
    while (st.ok() && st.stepRow()) {
      Scheduled s;
      s.id = st.text(0); s.userId = st.text(1); s.room = st.text(2);
      dec(st.text(3), s.text);
      s.parentId = st.text(4); s.quoteId = st.text(5);
      s.sendAt = st.integer(6); s.repeatSec = st.integer(7);
      g_db.scheduled.push_back(s);
    }
    Stmt atts("SELECT scheduled_id,file_id,name,type,url,size,image "
              "FROM scheduled_attachments ORDER BY scheduled_id,idx");
    while (atts.ok() && atts.stepRow())
      for (auto& s : g_db.scheduled)
        if (s.id == atts.text(0)) {
          Attachment a;
          a.id = atts.text(1); a.name = atts.text(2); a.type = atts.text(3);
          a.url = atts.text(4); a.size = atts.integer(5); a.image = atts.boolean(6);
          s.attachments.push_back(a);
        }
  }
  {
    Stmt st("SELECT id,channel_id,name,token_hash,created_by,created FROM webhooks");
    while (st.ok() && st.stepRow()) {
      Webhook w;
      w.id = st.text(0); w.channelId = st.text(1); w.name = st.text(2);
      w.tokenHash = st.text(3); w.createdBy = st.text(4); w.created = st.integer(5);
      g_db.webhooks.push_back(w);
    }
  }
  {
    Stmt st("SELECT ts,event,detail_enc FROM audit ORDER BY idx");
    while (st.ok() && st.stepRow()) {
      AuditEvent e;
      e.ts = st.integer(0); e.event = st.text(1);
      dec(st.text(2), e.detail);
      g_auditRing.push_back(e);
    }
    while (g_auditRing.size() > 200) g_auditRing.pop_front();
  }
  {
    Stmt st("SELECT id,user_id,username_index,ip,ts,ok FROM login_history "
            "ORDER BY ts");
    while (st.ok() && st.stepRow()) {
      LoginHistory h;
      h.id = st.text(0); h.userId = st.text(1); h.usernameIdx = st.text(2);
      h.ip = st.text(3); h.ts = st.integer(4); h.ok = st.boolean(5);
      g_db.loginHistory.push_back(h);
    }
  }
  {
    Stmt st("SELECT user_id,target_id FROM blocks");
    while (st.ok() && st.stepRow())
      g_db.blocks.push_back({st.text(0), st.text(1)});
    Stmt st2("SELECT user_id,target_id FROM user_mutes");
    while (st2.ok() && st2.stepRow())
      g_db.userMutes.push_back({st2.text(0), st2.text(1)});
    Stmt st3("SELECT user_id,room,text_enc,updated FROM drafts");
    while (st3.ok() && st3.stepRow()) {
      Draft d;
      d.userId = st3.text(0); d.room = st3.text(1);
      dec(st3.text(2), d.text); d.updated = st3.integer(3);
      g_db.drafts.push_back(d);
    }
    Stmt st4("SELECT user_id,room,muted,notify_level,starred FROM room_prefs");
    while (st4.ok() && st4.stepRow()) {
      RoomPref p;
      p.userId = st4.text(0); p.room = st4.text(1); p.muted = st4.boolean(2);
      p.notifyLevel = st4.text(3); p.starred = st4.boolean(4);
      g_db.roomPrefs.push_back(p);
    }
    Stmt st5("SELECT user_id,message_id FROM thread_follows");
    while (st5.ok() && st5.stepRow())
      g_db.threadFollows.push_back({st5.text(0), st5.text(1)});
  }
  {
    Stmt st("SELECT code,channel_id,created_by,max_uses,uses,expires_at,created "
            "FROM invites");
    while (st.ok() && st.stepRow()) {
      Invite i;
      i.code = st.text(0); i.channelId = st.text(1); i.createdBy = st.text(2);
      i.maxUses = st.integer(3); i.uses = st.integer(4);
      i.expiresAt = st.integer(5); i.created = st.integer(6);
      g_db.invites.push_back(i);
    }
    Stmt ws("SELECT name,icon,welcome_message FROM workspace WHERE id=1");
    if (ws.ok() && ws.stepRow()) {
      g_db.workspaceName = ws.text(0);
      g_db.workspaceIcon = ws.text(1);
      g_db.workspaceWelcome = ws.text(2);
    }
    Stmt cmd("SELECT id,name,response,created_by,created FROM commands");
    while (cmd.ok() && cmd.stepRow()) {
      SlashCommand c;
      c.id = cmd.text(0); c.name = cmd.text(1); c.response = cmd.text(2);
      c.createdBy = cmd.text(3); c.created = cmd.integer(4);
      g_db.commands.push_back(c);
    }
    Stmt ar("SELECT id,keyword,response,created_by,created FROM autoreplies");
    while (ar.ok() && ar.stepRow()) {
      Autoreply a;
      a.id = ar.text(0); a.keyword = ar.text(1); a.response = ar.text(2);
      a.createdBy = ar.text(3); a.created = ar.integer(4);
      g_db.autoreplies.push_back(a);
    }
    Stmt ka("SELECT id,user_id,keyword FROM keyword_alerts");
    while (ka.ok() && ka.stepRow())
      g_db.keywordAlerts.push_back({ka.text(0), ka.text(1), ka.text(2)});
    Stmt cv("SELECT channel_id,text_enc,editor_id,updated FROM canvas");
    while (cv.ok() && cv.stepRow()) {
      CanvasDoc c;
      c.channelId = cv.text(0); dec(cv.text(1), c.text);
      c.editorId = cv.text(2); c.updated = cv.integer(3);
      g_db.canvases.push_back(c);
    }
    Stmt tk("SELECT id,channel_id,title,assignee_id,due_at,done,created_by,"
            "created FROM tasks");
    while (tk.ok() && tk.stepRow()) {
      TaskItem t;
      t.id = tk.text(0); t.channelId = tk.text(1); t.title = tk.text(2);
      t.assigneeId = tk.text(3); t.dueAt = tk.integer(4); t.done = tk.boolean(5);
      t.createdBy = tk.text(6); t.created = tk.integer(7);
      g_db.tasks.push_back(t);
    }
    Stmt ev("SELECT id,channel_id,title,starts_at,description,created_by,"
            "created FROM events");
    while (ev.ok() && ev.stepRow()) {
      EventItem e;
      e.id = ev.text(0); e.channelId = ev.text(1); e.title = ev.text(2);
      e.startsAt = ev.integer(3); e.description = ev.text(4);
      e.createdBy = ev.text(5); e.created = ev.integer(6);
      g_db.events.push_back(e);
    }
    Stmt rs("SELECT event_id,user_id,going FROM event_rsvps");
    while (rs.ok() && rs.stepRow())
      for (auto& e : g_db.events)
        if (e.id == rs.text(0)) e.rsvps[rs.text(1)] = rs.text(2);
    Stmt bm("SELECT id,channel_id,label,url,created_by,created FROM bookmarks");
    while (bm.ok() && bm.stepRow()) {
      Bookmark b;
      b.id = bm.text(0); b.channelId = bm.text(1); b.label = bm.text(2);
      b.url = bm.text(3); b.createdBy = bm.text(4); b.created = bm.integer(5);
      g_db.bookmarks.push_back(b);
    }
    Stmt em("SELECT name,file_id,created_by,created FROM custom_emoji");
    while (em.ok() && em.stepRow()) {
      CustomEmoji e;
      e.name = em.text(0); e.fileId = em.text(1);
      e.createdBy = em.text(2); e.created = em.integer(3);
      g_db.emoji.push_back(e);
    }
    Stmt ss("SELECT id,user_id,q FROM saved_searches");
    while (ss.ok() && ss.stepRow())
      g_db.savedSearches.push_back({ss.text(0), ss.text(1), ss.text(2)});
    Stmt wf("SELECT word FROM word_filter");
    while (wf.ok() && wf.stepRow()) g_db.wordFilter.push_back(wf.text(0));
    Stmt ex("SELECT id,kind,owner_id,room,target_id,data_enc,created,updated "
            "FROM extras ORDER BY created, id");
    while (ex.ok() && ex.stepRow()) {
      Extra e;
      e.id = ex.text(0); e.kind = ex.text(1); e.ownerId = ex.text(2);
      e.room = ex.text(3); e.targetId = ex.text(4);
      dec(ex.text(5), e.dataJson);
      e.created = ex.integer(6); e.updated = ex.integer(7);
      if (e.kind == "__kv" && e.id == "workspace_invite_only") {
        Json data;
        JsonParser parser(e.dataJson);
        if (parser.parse(data) && data.type == Json::Obj) {
          const Json* flag = data.find("inviteOnly");
          if (flag && flag->type == Json::Bool) {
            g_db.workspaceInviteOnlySet = true;
            g_db.workspaceInviteOnly = flag->b;
          }
        }
      }
      if (e.kind == "workspace_invite") {
        Json data;
        JsonParser parser(e.dataJson);
        if (parser.parse(data) && data.type == Json::Obj) {
          Invite invite;
          invite.code = data.getStr("code", e.targetId);
          invite.channelId = "";
          invite.orgId = data.getStr("orgId");
          invite.createdBy = e.ownerId;
          invite.maxUses = data.getInt("maxUses");
          invite.uses = data.getInt("uses");
          invite.expiresAt = data.getInt("expiresAt");
          invite.created = e.created;
          if (!invite.code.empty()) g_db.invites.push_back(invite);
        }
        continue;
      }
      if (!e.id.empty() && !e.kind.empty()) g_db.extras.push_back(e);
    }
  }
  // Node-created databases store the first user as admin plus an
  // owner_id kv extra. Promote that user (or the first admin, or the
  // first real user) to owner so owner-only routes work after a
  // backend switch.
  {
    bool anyOwner = false;
    for (auto& u : g_db.users)
      if (!u.bot && u.role == "owner") anyOwner = true;
    if (!anyOwner) {
      std::string storedOwnerId;
      for (auto& e : g_db.extras) {
        if (e.id == "owner_id" && e.kind == "__kv") {
          Json parsed;
          JsonParser parser(e.dataJson);
          if (parser.parse(parsed) && parsed.type == Json::Str)
            storedOwnerId = parsed.str;
        }
      }
      User* promote = nullptr;
      for (auto& u : g_db.users)
        if (!u.bot && u.id == storedOwnerId) promote = &u;
      if (!promote)
        for (auto& u : g_db.users)
          if (!u.bot && (u.admin || u.role == "admin")) {
            promote = &u; break;
          }
      if (!promote)
        for (auto& u : g_db.users)
          if (!u.bot) { promote = &u; break; }
      if (promote) promote->role = "owner";
    }
    for (auto& u : g_db.users) syncAdminFlag(u);
  }
  return ok && !g_db.users.empty();
}

static bool loadDb() {
  g_startedAtSec = nowSec();
  g_dbPath = dbPathFor(g_dataFile);
  if (!initEncryptionKey(g_dbPath)) return false;
  const char* dbEnv = std::getenv("HACKO_DB");
  std::string dbKind = dbEnv ? dbEnv : "sqlite";
  for (auto& c : dbKind) if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
  if (dbKind == "mysql" || dbKind == "mariadb") {
    g_useMysql = true;
    auto envOr = [](const char* name, const char* fallback) {
      const char* v = std::getenv(name);
      return std::string(v && *v ? v : fallback);
    };
    std::string host = envOr("HACKO_MYSQL_HOST", "127.0.0.1");
    int port = std::atoi(envOr("HACKO_MYSQL_PORT", "3306").c_str());
    std::string user = envOr("HACKO_MYSQL_USER", "hacko");
    std::string database = envOr("HACKO_MYSQL_DATABASE", "hacko");
    const char* password = std::getenv("HACKO_MYSQL_PASSWORD");
    if (!password || !*password) {
      std::cerr << "[hacko] HACKO_DB=mysql needs HACKO_MYSQL_PASSWORD set "
                   "(plus HACKO_MYSQL_HOST/PORT/USER/DATABASE if not the "
                   "defaults). Refusing to start.\n";
      return false;
    }
    if (port <= 0 || port > 65535) {
      std::cerr << "[hacko] HACKO_MYSQL_PORT is not a valid port.\n";
      return false;
    }
    g_mysqlDesc = host + ":" + std::to_string(port) + "/" + database;
    std::string err;
    if (!g_mysql.connect(host, port, user, password, database, err)) {
      std::cerr << "[hacko] could not connect to MySQL " << g_mysqlDesc
                << ": " << err << "\n";
      return false;
    }
    if (!sqlExec(MYSQL_SCHEMA_SQL)) {
      std::cerr << "[hacko] MySQL database is not usable, refusing to "
                   "start: " << g_mysqlDesc << "\n";
      dbClose();
      return false;
    }
    std::cerr << "[hacko] storage: MySQL " << g_mysqlDesc << "\n";
  } else if (dbKind == "sqlite" || dbKind.empty()) {
    int rc = sqlite3_open_v2(g_dbPath.c_str(), &g_sqlite,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                                 SQLITE_OPEN_FULLMUTEX,
                             nullptr);
    if (rc != SQLITE_OK) {
      std::cerr << "[hacko] could not open database: " << g_dbPath << "\n";
      if (g_sqlite) { dbClose(); }
      return false;
    }
    chmod(g_dbPath.c_str(), 0600);
    if (!sqlExec("PRAGMA journal_mode=WAL") ||
        !sqlExec("PRAGMA foreign_keys=ON") ||
        !sqlExec("PRAGMA synchronous=NORMAL") ||
        !sqlExec("PRAGMA busy_timeout=5000") || !sqlExec(SCHEMA_SQL)) {
      std::cerr << "[hacko] database is not usable, refusing to start: "
                << g_dbPath << "\n";
      dbClose();
      return false;
    }
    chmod(g_dbPath.c_str(), 0600);
    chmod((g_dbPath + "-wal").c_str(), 0600);
    chmod((g_dbPath + "-shm").c_str(), 0600);
  } else {
    std::cerr << "[hacko] HACKO_DB must be sqlite or mysql, got: "
              << dbKind << "\n";
    return false;
  }
  // Envelope keys. Read meta before touching any data. A wrapped data
  // key means the master key only unwraps it. No wrapped key but a
  // verifier means an old database encrypted straight with the master
  // key: load it, then migrate to a fresh data key below. Neither means
  // a fresh database: make a data key now.
  std::map<std::string, std::string> meta;
  {
    Stmt st("SELECT `key`,value FROM meta");
    while (st.ok() && st.stepRow()) meta[st.text(0)] = st.text(1);
  }
  bool migrateDirectKey = false;
  auto refuseWrongKey = [&]() {
    std::cerr << "[hacko] wrong encryption key for "
              << (g_useMysql ? g_mysqlDesc : g_dbPath)
              << ". Refusing to start, database left untouched.\n";
    dbClose();
    return false;
  };
  if (!meta["wrapped_data_key"].empty()) {
    std::string dataKey;
    if (!decryptFieldWith(g_masterKey, meta["wrapped_data_key"], dataKey) ||
        dataKey.size() != 32)
      return refuseWrongKey();
    g_encKey = dataKey;
    g_wrappedDataKey = meta["wrapped_data_key"];
    g_keyVersion = std::atoll(meta["key_version"].c_str());
    if (g_keyVersion < 1) g_keyVersion = 1;
    std::string plain;
    if (!meta["verifier"].empty() &&
        (!decryptField(meta["verifier"], plain) || plain != "hacko-ok"))
      return refuseWrongKey();
  } else if (!meta["verifier"].empty()) {
    g_encKey = g_masterKey;
    std::string plain;
    if (!decryptField(meta["verifier"], plain) || plain != "hacko-ok")
      return refuseWrongKey();
    migrateDirectKey = true;
  } else {
    g_encKey = randomBytes(32);
    g_keyVersion = 1;
    g_wrappedDataKey = encryptFieldWith(g_masterKey, g_encKey);
  }
  long long userCount = 0;
  {
    Stmt st("SELECT COUNT(*) FROM users");
    if (st.ok() && st.stepRow()) userCount = st.integer(0);
  }
  if (userCount == 0) {
    if (migrateDirectKey) {
      // Meta only, no data to migrate. Start on a fresh data key.
      g_encKey = randomBytes(32);
      g_keyVersion = 1;
      g_wrappedDataKey = encryptFieldWith(g_masterKey, g_encKey);
    }
    // One-time import from a legacy JSON file: DATA_FILE itself when it
    // ends in .json, or data-cpp.json next to the database.
    std::vector<std::string> candidates;
    if (g_dataFile != g_dbPath) candidates.push_back(g_dataFile);
    candidates.push_back(dirOf(g_dbPath) + "/data-cpp.json");
    bool imported = false;
    for (auto& path : candidates) {
      std::string raw;
      if (!readWholeFile(path, raw) || raw.empty()) continue;
      if (raw.size() > 64 * 1024 * 1024) {
        std::cerr << "[hacko] legacy data file too large, refusing to start\n";
        dbClose();
        return false;
      }
      Json root;
      JsonParser parser(raw);
      Db fresh;
      if (!parser.parse(root) || !dbFromJson(root, fresh)) {
        std::cerr << "[hacko] legacy data file is corrupt, refusing to "
                     "overwrite it: " << path << "\n";
        dbClose();
        return false;
      }
      g_db = fresh;
      imported = true;
      std::cerr << "[hacko] imported legacy data from " << path << " into "
                << g_dbPath << "\n";
      break;
    }
    if (!imported) seedDb(g_db);
    std::lock_guard<std::mutex> lock(g_dbMutex);
    return saveDbLocked();
  }
  if (!loadFromSql()) {
    std::cerr << "[hacko] could not decrypt database (wrong encryption key?) "
              << g_dbPath << ". Refusing to start, database left untouched.\n";
    dbClose();
    return false;
  }
  if (migrateDirectKey) {
    // Move to envelope keys: new random data key, every encrypted field
    // re-encrypted by the save below in one transaction. Two stored
    // values are pre-encrypted strings, so unwrap them with the old key
    // first: TOTP secrets and the OIDC client secret.
    std::map<std::string, std::string> totpPlain;
    for (auto& u : g_db.users) {
      if (u.totpSecretEnc.empty()) continue;
      std::string plain;
      if (decryptField(u.totpSecretEnc, plain)) totpPlain[u.id] = plain;
    }
    std::map<std::string, std::string> oidcSecretPlain;
    for (auto& extra : g_db.extras) {
      if (extra.kind != "oidc_config") continue;
      Json data;
      JsonParser parser(extra.dataJson);
      if (!parser.parse(data) || data.type != Json::Obj) continue;
      std::string enc = data.getStr("clientSecretEnc");
      std::string plain;
      if (!enc.empty() && decryptField(enc, plain))
        oidcSecretPlain[extra.id] = plain;
    }
    g_encKey = randomBytes(32);
    g_keyVersion = 1;
    g_wrappedDataKey = encryptFieldWith(g_masterKey, g_encKey);
    for (auto& u : g_db.users) {
      auto it = totpPlain.find(u.id);
      if (it != totpPlain.end()) u.totpSecretEnc = encryptField(it->second);
    }
    for (auto& extra : g_db.extras) {
      auto it = oidcSecretPlain.find(extra.id);
      if (it == oidcSecretPlain.end()) continue;
      Json data;
      JsonParser parser(extra.dataJson);
      if (!parser.parse(data) || data.type != Json::Obj) continue;
      data.set("clientSecretEnc", Json::string(encryptField(it->second)));
      extra.dataJson = jsonStringify(data);
    }
    for (auto& h : g_db.loginHistory) {
      for (auto& u : g_db.users) {
        if (u.id != h.userId) continue;
        std::string lower = u.username;
        for (auto& c : lower)
          if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        h.usernameIdx = usernameIndex(lower);
      }
    }
    std::lock_guard<std::mutex> lock(g_dbMutex);
    if (!saveDbLocked()) {
      std::cerr << "[hacko] could not migrate database to envelope keys. "
                   "Refusing to start.\n";
      dbClose();
      return false;
    }
    std::cerr << "[hacko] migrated database to envelope keys, key version 1\n";
  }
  return true;
}
// User index, rebuilt when the user count changes. Linear
// scans per lookup made org loading and state building
// quadratic at a few hundred users. Caller holds db mutex.
static std::map<std::string, size_t> g_userIndex;
static size_t g_userIndexSize = static_cast<size_t>(-1);
static size_t userIndexLocked(const std::string& id) {
  if (g_userIndexSize != g_db.users.size()) {
    g_userIndex.clear();
    for (size_t i = 0; i < g_db.users.size(); i++)
      g_userIndex[g_db.users[i].id] = i;
    g_userIndexSize = g_db.users.size();
  }
  auto it = g_userIndex.find(id);
  if (it == g_userIndex.end()) return static_cast<size_t>(-1);
  if (it->second >= g_db.users.size() ||
      g_db.users[it->second].id != id) {
    g_userIndexSize = static_cast<size_t>(-1);
    return userIndexLocked(id);
  }
  return it->second;
}
static const User* findUserLocked(const std::string& id) {
  size_t at = userIndexLocked(id);
  return at == static_cast<size_t>(-1) ? nullptr : &g_db.users[at];
}
static User* findUserMutLocked(const std::string& id) {
  size_t at = userIndexLocked(id);
  return at == static_cast<size_t>(-1) ? nullptr : &g_db.users[at];
}
// Username lookup goes through the HMAC index column in SQL, so the
// plaintext username is never needed to find or de-duplicate an account.
// Caller holds g_dbMutex. Returns the user id, or "" when absent.
static std::string userIdByUsernameIndexLocked(const std::string& username) {
  if (!dbOpen()) return "";
  Stmt st("SELECT id FROM users WHERE username_index=?1");
  if (!st.ok()) return "";
  st.bind(1, usernameIndex(username));
  if (st.stepRow()) return st.text(0);
  return "";
}
static const User* findUsernameLocked(const std::string& username) {
  for (auto& u : g_db.users) if (u.username == username && !u.bot) return &u;
  return nullptr;
}
static const Channel* findChannelLocked(const std::string& id) {
  for (auto& c : g_db.channels) if (c.id == id) return &c;
  return nullptr;
}
static Channel* findChannelMutLocked(const std::string& id) {
  for (auto& c : g_db.channels) if (c.id == id) return &c;
  return nullptr;
}
static Message* findMessageMutLocked(const std::string& id) {
  for (auto& m : g_db.messages) if (m.id == id) return &m;
  return nullptr;
}
