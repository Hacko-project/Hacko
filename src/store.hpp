#pragma once
// Data model and persistence. Single translation unit: hacko-server.cpp
// includes this header once. g_dataFile is defined in hacko-server.cpp.
#include <algorithm>
#include <chrono>
#include <cstdio>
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

extern std::string g_dataFile;

static long long nowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
}
static long long nowSec() { return nowMs() / 1000; }

struct User {
  std::string id, username, displayName, status, saltHex, hashHex;
  std::string bio, timezone, statusEmoji, avatarColor;
  int iterations = PBKDF2_ITERATIONS;
  bool bot = false;
  bool admin = false;
  bool dnd = false;
  long long created = 0;
  long long lastSeen = 0;
  std::vector<std::string> savedMessageIds;
};
struct Channel {
  std::string id, name, topic, createdBy;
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
  long long ts = 0;
  bool edited = false, deleted = false;
  std::map<std::string, std::vector<std::string>> reactions;
  std::string type = "text";  // text, poll, system
  std::vector<Attachment> attachments;
  std::string pollQuestion;
  std::vector<PollOption> pollOptions;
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
  bool done = false;
};
struct Scheduled {
  std::string id, userId, room, text, parentId;
  long long sendAt = 0;
  std::vector<Attachment> attachments;
};
struct Webhook {
  std::string id, channelId, name, tokenHash, createdBy;
  long long created = 0;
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
};
static Db g_db;
static std::mutex g_dbMutex;

static std::string makeId(const std::string& prefix) { return prefix + "_" + randomHex(8); }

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
static Json dbToJson(const Db& db) {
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
    j.set("bio", Json::string(u.bio));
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
    u.bio = j.getStr("bio"); u.timezone = j.getStr("timezone");
    u.dnd = j.getBool("dnd"); u.statusEmoji = j.getStr("statusEmoji");
    u.avatarColor = j.getStr("avatarColor"); u.lastSeen = j.getInt("lastSeen");
    u.savedMessageIds = strListFrom(j, "savedMessageIds");
    if (!u.id.empty() && !u.username.empty()) db.users.push_back(u);
  }
  // Old data files have no admin: the first real user becomes admin.
  bool anyAdmin = false;
  for (auto& u : db.users) if (u.admin && !u.bot) anyAdmin = true;
  if (!anyAdmin)
    for (auto& u : db.users) if (!u.bot) { u.admin = true; break; }
  for (auto& j : channels->arr) {
    Channel c;
    c.id = j.getStr("id"); c.name = j.getStr("name"); c.topic = j.getStr("topic");
    c.createdBy = j.getStr("createdBy"); c.created = j.getInt("created");
    c.isPrivate = j.getBool("private"); c.archived = j.getBool("archived");
    c.membersSet = j.getBool("membersSet");
    c.members = strListFrom(j, "members");
    if (!c.id.empty()) db.channels.push_back(c);
  }
  for (auto& j : messages->arr) {
    Message m;
    m.id = j.getStr("id"); m.room = j.getStr("room"); m.authorId = j.getStr("authorId");
    m.text = j.getStr("text"); m.ts = j.getInt("ts");
    m.parentId = j.getStr("parentId");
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
// Caller holds g_dbMutex. Atomic write: temp file 0600, fsync, rename.
static bool saveDbLocked() {
  std::string data = jsonStringify(dbToJson(g_db));
  std::string tmp = g_dataFile + ".tmp." + randomHex(6);
  int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) { std::perror("open data temp"); return false; }
  size_t off = 0;
  while (off < data.size()) {
    ssize_t w = write(fd, data.data() + off, data.size() - off);
    if (w <= 0) { close(fd); unlink(tmp.c_str()); return false; }
    off += static_cast<size_t>(w);
  }
  if (fsync(fd) != 0) { /* still try rename */ }
  close(fd);
  if (rename(tmp.c_str(), g_dataFile.c_str()) != 0) {
    std::perror("rename data file");
    unlink(tmp.c_str());
    return false;
  }
  chmod(g_dataFile.c_str(), 0600);
  return true;
}
static bool loadDb() {
  std::ifstream in(g_dataFile, std::ios::binary);
  if (!in) {
    seedDb(g_db);
    std::lock_guard<std::mutex> lock(g_dbMutex);
    return saveDbLocked();
  }
  std::stringstream ss;
  ss << in.rdbuf();
  std::string raw = ss.str();
  if (raw.size() > 64 * 1024 * 1024) {
    std::cerr << "[hacko] data file too large, refusing to start\n";
    return false;
  }
  Json root;
  JsonParser parser(raw);
  if (!parser.parse(root) || !dbFromJson(root, g_db)) {
    std::cerr << "[hacko] data file is corrupt, refusing to overwrite it: "
              << g_dataFile << "\n";
    return false;
  }
  chmod(g_dataFile.c_str(), 0600);
  return true;
}
static const User* findUserLocked(const std::string& id) {
  for (auto& u : g_db.users) if (u.id == id) return &u;
  return nullptr;
}
static User* findUserMutLocked(const std::string& id) {
  for (auto& u : g_db.users) if (u.id == id) return &u;
  return nullptr;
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
