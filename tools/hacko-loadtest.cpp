// Hacko load tester. Real users through real endpoints.
// Build: g++ -O2 -std=c++17 -pthread -o tools/hacko-loadtest tools/hacko-loadtest.cpp
// Run:   tools/hacko-loadtest --url http://127.0.0.1:3000 --users 100
// Every test user signs up, logs in, joins the general channel,
// types, sends messages, reacts, DMs, holds a live event stream,
// and a rotating set joins voice through the call relay with
// text to speech audio frames. Nothing is faked server side.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <netdb.h>
#include <poll.h>
#include <random>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

static std::atomic<bool> g_stop{false};
static void onSignal(int) { g_stop = true; }
static long long nowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
}
static void sleepMs(int ms) {
  for (int done = 0; done < ms && !g_stop; done += 20)
    std::this_thread::sleep_for(std::chrono::milliseconds(
        std::min(20, ms - done)));
}
static std::string jsonEsc(const std::string& s) {
  std::string out;
  for (char c : s) {
    if (c == '"' || c == '\\') { out += '\\'; out += c; }
    else if (c == '\n') out += "\\n";
    else out += c;
  }
  return out;
}
// Pull "key":"value" out of a JSON body. Enough for ids we need.
static std::string jsonStr(const std::string& body, const std::string& key) {
  std::string pat = "\"" + key + "\":\"";
  size_t at = body.find(pat);
  if (at == std::string::npos) return "";
  at += pat.size();
  std::string out;
  for (size_t i = at; i < body.size(); i++) {
    if (body[i] == '\\' && i + 1 < body.size()) { out += body[i + 1]; i++; }
    else if (body[i] == '"') break;
    else out += body[i];
  }
  return out;
}
static std::string randomHex(int bytes) {
  std::ifstream in("/dev/urandom", std::ios::binary);
  std::string out;
  const char* hex = "0123456789abcdef";
  for (int i = 0; i < bytes; i++) {
    unsigned char b = 0;
    if (in) in.read(reinterpret_cast<char*>(&b), 1);
    else b = static_cast<unsigned char>(rand());
    out += hex[b >> 4]; out += hex[b & 15];
  }
  return out;
}

struct Config {
  std::string host = "127.0.0.1";
  int port = 3000;
  int users = 100;
  int durationSec = 60;
  int rampPerSec = 50;
  double msgPerMin = 2.0;      // messages per user per minute
  int voiceUsers = 24;         // concurrent voice, rotated
  int sseUsers = 2000;         // cap on held live streams
  int workers = 128;
  std::string runId;
  std::string token;           // per run admin token, never printed
  std::string statusFile;
  std::string stopFile;
  std::string runFile;         // usernames and passwords, mode 600
  bool cleanup = false;
  std::string adminUser;
  std::string adminPassEnv = "HACKO_LOADTEST_ADMIN_PASSWORD";
};

struct Stats {
  std::atomic<long long> signedUp{0}, signupFail{0}, loggedIn{0},
      loginFail{0}, joined{0}, messages{0}, messageFail{0}, dms{0},
      typing{0}, reactions{0}, sseOpen{0}, sseEvents{0},
      voiceJoins{0}, voiceFrames{0}, voiceReceived{0}, errors{0};
  std::mutex mu;
  std::map<std::string, long long> errByType;
  std::vector<int> msgLatencyMs, loginLatencyMs;
  void err(const std::string& kind) {
    errors++;
    std::lock_guard<std::mutex> lock(mu);
    errByType[kind]++;
  }
  void latency(std::vector<int>& v, long long ms) {
    std::lock_guard<std::mutex> lock(mu);
    if (v.size() < 200000) v.push_back(static_cast<int>(ms));
  }
};
static Stats g_stats;
static Config g_cfg;

static int connectTcp() {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  std::string port = std::to_string(g_cfg.port);
  if (getaddrinfo(g_cfg.host.c_str(), port.c_str(), &hints, &res) != 0)
    return -1;
  int fd = -1;
  for (addrinfo* p = res; p; p = p->ai_next) {
    fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
    if (fd < 0) continue;
    timeval tv{2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
    close(fd); fd = -1;
  }
  freeaddrinfo(res);
  return fd;
}
static bool sendAll(int fd, const std::string& data) {
  size_t done = 0;
  while (done < data.size()) {
    ssize_t n = send(fd, data.data() + done, data.size() - done, 0);
    if (n <= 0) return false;
    done += static_cast<size_t>(n);
  }
  return true;
}
static bool responseComplete(const std::string& raw) {
  size_t headEnd = raw.find("\r\n\r\n");
  if (headEnd == std::string::npos) return false;
  std::string head = raw.substr(0, headEnd);
  std::string body = raw.substr(headEnd + 4);
  if (head.find("chunked") != std::string::npos)
    return body.find("\r\n0\r\n\r\n") != std::string::npos ||
           body.rfind("0\r\n\r\n", 0) == 0;
  size_t at = head.find("Content-Length:");
  if (at == std::string::npos) at = head.find("content-length:");
  if (at == std::string::npos) return false;
  long len = atol(head.c_str() + at + 15);
  return static_cast<long>(body.size()) >= len;
}
static std::string recvAll(int fd) {
  std::string out;
  char buf[16384];
  long long deadline = nowMs() + 30000;
  while (!g_stop && nowMs() < deadline) {
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n > 0) {
      out.append(buf, static_cast<size_t>(n));
      if (out.size() > 8 * 1024 * 1024) break;
      if (responseComplete(out)) break;
      continue;
    }
    if (n == 0) break;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
      continue;
    break;
  }
  return out;
}

struct User {
  int index = 0;
  std::string username, password, id;
  std::map<std::string, std::string> cookies;
  bool ready = false;
  long long nextMsgAt = 0;
  int sent = 0;
};
static std::vector<User> g_users;
static std::vector<std::atomic<char>> g_userBusy;

struct HttpResult {
  int status = 0;
  std::string body;
  long long ms = 0;
};
// One real HTTP request, cookies kept per user, CSRF header sent
// the same way the page sends it.
static HttpResult http(User* user, const std::string& method,
                       const std::string& path, const std::string& body) {
  HttpResult out;
  long long t0 = nowMs();
  int fd = connectTcp();
  if (fd < 0) { g_stats.err("connect"); return out; }
  std::string req = method + " " + path + " HTTP/1.1\r\nHost: " +
      g_cfg.host + ":" + std::to_string(g_cfg.port) +
      "\r\nConnection: close\r\nUser-Agent: hacko-loadtest\r\n";
  if (!g_cfg.token.empty())
    req += "X-Hacko-Loadtest: " + g_cfg.token + "\r\n";
  if (user && !user->cookies.empty()) {
    req += "Cookie: ";
    bool first = true;
    for (auto& kv : user->cookies) {
      if (!first) req += "; ";
      req += kv.first + "=" + kv.second;
      first = false;
    }
    req += "\r\n";
    auto csrf = user->cookies.find("hacko_csrf");
    if (method != "GET" && csrf != user->cookies.end())
      req += "X-CSRF-Token: " + csrf->second + "\r\n";
  }
  if (!body.empty() || method == "POST" || method == "PATCH") {
    req += "Content-Type: application/json\r\nContent-Length: " +
        std::to_string(body.size()) + "\r\n";
  }
  req += "\r\n" + body;
  if (!sendAll(fd, req)) { close(fd); g_stats.err("send"); return out; }
  std::string raw = recvAll(fd);
  close(fd);
  out.ms = nowMs() - t0;
  size_t sp = raw.find(' ');
  if (sp != std::string::npos) out.status = atoi(raw.c_str() + sp + 1);
  size_t headEnd = raw.find("\r\n\r\n");
  std::string head = headEnd == std::string::npos ? raw : raw.substr(0, headEnd);
  out.body = headEnd == std::string::npos ? "" : raw.substr(headEnd + 4);
  // Chunked bodies: strip chunk sizes, keep the JSON text.
  if (head.find("chunked") != std::string::npos) {
    std::string clean;
    size_t at = 0;
    while (at < out.body.size()) {
      size_t eol = out.body.find("\r\n", at);
      if (eol == std::string::npos) break;
      long len = strtol(out.body.substr(at, eol - at).c_str(), nullptr, 16);
      if (len <= 0) break;
      clean += out.body.substr(eol + 2, static_cast<size_t>(len));
      at = eol + 2 + static_cast<size_t>(len) + 2;
    }
    if (!clean.empty()) out.body = clean;
  }
  if (user) {
    size_t at = 0;
    while (true) {
      size_t sc = head.find("Set-Cookie:", at);
      if (sc == std::string::npos) break;
      size_t eol = head.find("\r\n", sc);
      std::string line = head.substr(sc + 11, eol - sc - 11);
      size_t eq = line.find('=');
      size_t semi = line.find(';');
      if (eq != std::string::npos) {
        std::string name = line.substr(0, eq);
        size_t b = name.find_first_not_of(" ");
        if (b != std::string::npos) name = name.substr(b);
        std::string value = line.substr(
            eq + 1, (semi == std::string::npos ? line.size() : semi) - eq - 1);
        if (!value.empty()) user->cookies[name] = value;
        else user->cookies.erase(name);
      }
      at = sc + 11;
    }
  }
  return out;
}

// ---- Voice: text to speech PCM through the real call relay ----
// If espeak-ng or espeak is on the machine, phrases are rendered
// by it. If not, a synthetic speech-like voice is made from the
// text and labelled synthetic in the report. Either way the frames
// are the same kind 1 PCM frames the page sends: 16 kHz, 16 bit,
// 50 ms per frame.
static std::string g_voiceKind = "synthetic voice (no espeak found)";
static std::vector<int16_t> g_ttsPcm;
static std::vector<int16_t> synthVoice(const std::string& text, int seed) {
  std::vector<int16_t> pcm;
  const int rate = 16000;
  double base = 95 + (seed % 60);
  for (size_t i = 0; i < text.size(); i++) {
    char c = text[i];
    if (c == ' ') { pcm.insert(pcm.end(), rate / 12, 0); continue; }
    double f0 = base * (1.0 + 0.18 * sin(i * 1.7 + seed));
    double f1 = 400 + (c % 7) * 130;    // formant-ish peaks
    double f2 = 1100 + (c % 11) * 140;
    int samples = rate * 70 / 1000;     // 70 ms per letter
    for (int s = 0; s < samples; s++) {
      double t = static_cast<double>(s) / rate;
      double env = sin(3.14159 * s / samples);
      double v = 0.55 * sin(2 * 3.14159 * f0 * t) +
                 0.30 * sin(2 * 3.14159 * f1 * t) +
                 0.15 * sin(2 * 3.14159 * f2 * t);
      pcm.push_back(static_cast<int16_t>(v * env * 9000));
    }
  }
  return pcm;
}
static bool loadEspeak() {
  const char* bins[] = {"espeak-ng", "espeak"};
  for (const char* bin : bins) {
    std::string wav = "/tmp/hacko-loadtest-tts-" +
        std::to_string(getpid()) + ".wav";
    std::string cmd = std::string(bin) +
        " -v en -s 150 -w " + wav +
        " \"Hello from the Hacko load test. This is a test user "
        "talking in voice chat.\" 2>/dev/null";
    if (system(cmd.c_str()) != 0) continue;
    std::ifstream in(wav, std::ios::binary);
    if (!in) continue;
    std::string data((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    unlink(wav.c_str());
    if (data.size() < 100 || data.compare(0, 4, "RIFF") != 0) continue;
    // Walk WAV chunks to fmt and data.
    int channels = 1, bits = 16, rate = 22050;
    size_t at = 12;
    std::string pcmRaw;
    while (at + 8 <= data.size()) {
      std::string id = data.substr(at, 4);
      uint32_t len = static_cast<uint8_t>(data[at + 4]) |
          (static_cast<uint8_t>(data[at + 5]) << 8) |
          (static_cast<uint8_t>(data[at + 6]) << 16) |
          (static_cast<uint32_t>(static_cast<uint8_t>(data[at + 7])) << 24);
      if (id == "fmt " && at + 8 + 16 <= data.size()) {
        channels = static_cast<uint8_t>(data[at + 10]) |
            (static_cast<uint8_t>(data[at + 11]) << 8);
        rate = static_cast<uint8_t>(data[at + 12]) |
            (static_cast<uint8_t>(data[at + 13]) << 8) |
            (static_cast<uint8_t>(data[at + 14]) << 16);
        bits = static_cast<uint8_t>(data[at + 22]) |
            (static_cast<uint8_t>(data[at + 23]) << 8);
      } else if (id == "data") {
        pcmRaw = data.substr(at + 8, len);
        break;
      }
      at += 8 + len + (len % 2);
    }
    if (pcmRaw.empty() || bits != 16) continue;
    // Downmix and resample to 16 kHz mono.
    std::vector<int16_t> mono;
    for (size_t i = 0; i + 2 * channels <= pcmRaw.size();
         i += 2 * channels) {
      int16_t s = static_cast<int16_t>(
          static_cast<uint8_t>(pcmRaw[i]) |
          (static_cast<uint8_t>(pcmRaw[i + 1]) << 8));
      mono.push_back(s);
    }
    double step = static_cast<double>(rate) / 16000.0;
    for (double pos = 0; pos + 1 < mono.size(); pos += step)
      g_ttsPcm.push_back(mono[static_cast<size_t>(pos)]);
    if (!g_ttsPcm.empty()) {
      g_voiceKind = std::string("text to speech (") + bin + ")";
      return true;
    }
  }
  return false;
}

// WebSocket client for the call relay, masked frames like a browser.
static bool wsSend(int fd, int opcode, const std::string& payload) {
  std::string frame;
  frame += static_cast<char>(0x80 | opcode);
  size_t len = payload.size();
  if (len < 126) frame += static_cast<char>(0x80 | len);
  else if (len < 65536) {
    frame += static_cast<char>(0x80 | 126);
    frame += static_cast<char>(len >> 8);
    frame += static_cast<char>(len & 255);
  } else {
    frame += static_cast<char>(0x80 | 127);
    for (int i = 7; i >= 0; i--)
      frame += static_cast<char>((len >> (i * 8)) & 255);
  }
  std::string mask = randomHex(4);
  // randomHex gives hex text; use its bytes as the mask.
  frame += mask.substr(0, 4);
  for (size_t i = 0; i < len; i++)
    frame += static_cast<char>(payload[i] ^ mask[i % 4]);
  return sendAll(fd, frame);
}
static int wsConnect(User& user, const std::string& room,
                     const std::string& callId) {
  int fd = connectTcp();
  if (fd < 0) return -1;
  std::string key = randomHex(16);
  // Base64 of the raw key bytes is not checked for content, only
  // presence, but send a proper looking one anyway.
  static const char* b64 =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string keyB64;
  for (size_t i = 0; i + 2 < key.size(); i += 3) {
    int v = (key[i] << 16) | (key[i + 1] << 8) | key[i + 2];
    keyB64 += b64[(v >> 18) & 63]; keyB64 += b64[(v >> 12) & 63];
    keyB64 += b64[(v >> 6) & 63]; keyB64 += b64[v & 63];
  }
  std::string req = "GET /api/call/relay?room=" + room +
      "&callId=" + callId + " HTTP/1.1\r\nHost: " + g_cfg.host + ":" +
      std::to_string(g_cfg.port) +
      "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
      "Sec-WebSocket-Key: " + keyB64 +
      "\r\nSec-WebSocket-Version: 13\r\n";
  if (!g_cfg.token.empty())
    req += "X-Hacko-Loadtest: " + g_cfg.token + "\r\n";
  auto session = user.cookies.find("hacko_session");
  if (session != user.cookies.end())
    req += "Cookie: hacko_session=" + session->second + "\r\n";
  req += "\r\n";
  if (!sendAll(fd, req)) { close(fd); return -1; }
  std::string head;
  char buf[4096];
  while (head.find("\r\n\r\n") == std::string::npos && head.size() < 16384) {
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) { close(fd); return -1; }
    head.append(buf, static_cast<size_t>(n));
  }
  if (head.find(" 101") == std::string::npos) {
    close(fd);
    g_stats.err("voice-join");
    return -1;
  }
  int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  return fd;
}
// One voice user: joins a relay call in the general channel,
// sends presence every second and TTS audio frames, counts
// frames heard from the others, leaves after the slice.
static void voiceSlice(User& user, int group, int seconds) {
  std::string callId = "loadtest-" + g_cfg.runId + "-g" +
      std::to_string(group);
  int fd = wsConnect(user, "c_general", callId);
  if (fd < 0) return;
  g_stats.voiceJoins++;
  std::vector<int16_t> pcm = g_ttsPcm.empty()
      ? synthVoice("Hello from load test user " +
                   std::to_string(user.index) +
                   ". Voice chat test, one two three.", user.index)
      : g_ttsPcm;
  size_t pos = (user.index * 8000) % std::max<size_t>(pcm.size(), 1);
  long long endAt = nowMs() + seconds * 1000LL;
  long long nextAudio = nowMs(), nextPresence = 0;
  std::string inbuf;
  while (!g_stop && nowMs() < endAt) {
    long long now = nowMs();
    if (now >= nextPresence) {
      std::string frame(1, static_cast<char>(0));
      if (!wsSend(fd, 2, frame)) break;
      nextPresence = now + 1000;
    }
    if (now >= nextAudio) {
      std::string frame(1, static_cast<char>(1));
      for (int i = 0; i < 800; i++) {
        int16_t s = pcm[pos % pcm.size()];
        pos++;
        frame += static_cast<char>(s & 255);
        frame += static_cast<char>((s >> 8) & 255);
      }
      if (!wsSend(fd, 2, frame)) break;
      g_stats.voiceFrames++;
      nextAudio = now + 50;
    }
    pollfd pfd{fd, POLLIN, 0};
    if (poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN)) {
      char buf[65536];
      ssize_t n = recv(fd, buf, sizeof(buf), 0);
      if (n <= 0) break;
      inbuf.append(buf, static_cast<size_t>(n));
      // Count whole binary frames, drop the rest of the buffer
      // when it grows past a few frames.
      size_t at = 0;
      while (at + 2 <= inbuf.size()) {
        int opcode = static_cast<uint8_t>(inbuf[at]) & 0x0f;
        size_t len = static_cast<uint8_t>(inbuf[at + 1]) & 0x7f;
        size_t off = 2;
        if (len == 126) {
          if (at + 4 > inbuf.size()) break;
          len = (static_cast<uint8_t>(inbuf[at + 2]) << 8) |
              static_cast<uint8_t>(inbuf[at + 3]);
          off = 4;
        } else if (len == 127) {
          if (at + 10 > inbuf.size()) break;
          len = 0;
          for (int i = 0; i < 8; i++)
            len = (len << 8) | static_cast<uint8_t>(inbuf[at + 2 + i]);
          off = 10;
        }
        if (at + off + len > inbuf.size()) break;
        if (opcode == 2 && len > 0 &&
            static_cast<uint8_t>(inbuf[at + off]) == 1)
          g_stats.voiceReceived++;
        at += off + len;
      }
      inbuf.erase(0, at);
      if (inbuf.size() > 1048576) inbuf.clear();
    }
  }
  wsSend(fd, 8, "");
  close(fd);
}

// ---- User setup: signup, login, me, join, first message ----
static const char* kPhrases[] = {
    "hello everyone, load test user here",
    "testing Hacko with a lot of people online",
    "this message came through the real message endpoint",
    "typing, sending, reacting, all real requests",
    "voice chat is running too, can you hear the test users",
    "Hack Club scale test, checking everything holds up",
    "another message from the load test",
    "checking the general channel stays fast",
};
static bool setupUser(User& user) {
  // Page load first for the CSRF cookie, like a browser.
  http(&user, "GET", "/", "");
  std::string body = "{\"username\":\"" + user.username +
      "\",\"displayName\":\"Load test " + std::to_string(user.index) +
      "\",\"email\":\"" + user.username + "@example.com" +
      "\",\"password\":\"" + user.password + "\"}";
  HttpResult su = http(&user, "POST", "/api/signup", body);
  bool countedSignup = false;
  if (su.status == 201 || su.status == 200) {
    g_stats.signedUp++;
    countedSignup = true;
  } else if (su.status != 0 && su.status != 409) {
    g_stats.signupFail++;
    g_stats.err("signup-" + std::to_string(su.status));
    return false;
  }
  // Status 0 means the reply timed out under load. The account
  // may still have been made, so try the real login next.
  // Real login as its own request, fresh cookies kept.
  std::string loginBody = "{\"username\":\"" + user.username +
      "\",\"password\":\"" + user.password + "\"}";
  HttpResult li = http(&user, "POST", "/api/login", loginBody);
  if (li.status != 200) {
    g_stats.loginFail++;
    g_stats.err("login-" + std::to_string(li.status));
    return false;
  }
  g_stats.loggedIn++;
  if (!countedSignup) g_stats.signedUp++;
  g_stats.latency(g_stats.loginLatencyMs, li.ms);
  user.id = jsonStr(li.body, "id");
  if (user.id.empty()) {
    HttpResult me = http(&user, "GET", "/api/me", "");
    user.id = jsonStr(me.body, "id");
  }
  HttpResult join = http(&user, "POST", "/api/channels/c_general/join",
                         "{}");
  if (join.status == 200) g_stats.joined++;
  else g_stats.err("join-" + std::to_string(join.status));
  user.ready = true;
  return true;
}
static void userAction(User& user) {
  user.sent++;
  std::string phrase = kPhrases[(user.index + user.sent) %
      (sizeof(kPhrases) / sizeof(kPhrases[0]))];
  HttpResult typing = http(&user, "POST", "/api/typing",
      "{\"room\":\"c_general\"}");
  if (typing.status == 200) g_stats.typing++;
  else g_stats.err("typing-" + std::to_string(typing.status));
  sleepMs(120);
  std::string text = phrase + " (" + user.username + " #" +
      std::to_string(user.sent) + ")";
  HttpResult msg = http(&user, "POST", "/api/messages",
      "{\"room\":\"c_general\",\"text\":\"" + jsonEsc(text) + "\"}");
  if (msg.status == 200 || msg.status == 201) {
    g_stats.messages++;
    g_stats.latency(g_stats.msgLatencyMs, msg.ms);
    std::string msgId = jsonStr(msg.body, "id");
    if (!msgId.empty() && user.sent % 2 == 1) {
      HttpResult react = http(&user, "POST",
          "/api/messages/" + msgId + "/react",
          "{\"emoji\":\"\\ud83d\\udc4d\"}");
      if (react.status == 200) g_stats.reactions++;
    }
  } else {
    g_stats.messageFail++;
    g_stats.err("message-" + std::to_string(msg.status));
  }
  // DM the next test user every third round.
  if (user.sent % 2 == 0 && g_users.size() > 1) {
    User& other = g_users[(user.index + 1) % g_users.size()];
    if (!other.id.empty() && !user.id.empty()) {
      std::string a = std::min(user.id, other.id);
      std::string b = std::max(user.id, other.id);
      HttpResult dm = http(&user, "POST", "/api/messages",
          "{\"room\":\"dm." + a + "." + b +
          "\",\"text\":\"load test DM from " + user.username + "\"}");
      if (dm.status == 200 || dm.status == 201) g_stats.dms++;
      else g_stats.err("dm-" + std::to_string(dm.status));
    }
  }
}

// Live event streams held open, counted in one poll loop.
static void sseLoop(std::vector<User*> users, long long endAt) {
  struct Stream { int fd; std::string buf; };
  std::vector<Stream> streams;
  // Open every stream first, then read heads together. Reading
  // each head one by one meant 200 users spent the whole run
  // opening streams and counted zero events.
  struct Pending { int fd; std::string head; };
  std::vector<Pending> pending;
  for (User* user : users) {
    if (g_stop) break;
    int fd = connectTcp();
    if (fd < 0) { g_stats.err("sse-connect"); continue; }
    std::string req = "GET /api/events HTTP/1.1\r\nHost: " +
        g_cfg.host + ":" + std::to_string(g_cfg.port) +
        "\r\nAccept: text/event-stream\r\n";
    if (!g_cfg.token.empty())
      req += "X-Hacko-Loadtest: " + g_cfg.token + "\r\n";
    auto session = user->cookies.find("hacko_session");
    if (session != user->cookies.end())
      req += "Cookie: hacko_session=" + session->second + "\r\n";
    req += "\r\n";
    if (!sendAll(fd, req)) { close(fd); continue; }
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    pending.push_back({fd, ""});
  }
  long long headDeadline = nowMs() + 15000;
  while (!pending.empty() && !g_stop && nowMs() < headDeadline) {
    std::vector<pollfd> pfds;
    for (auto& s : pending) pfds.push_back({s.fd, POLLIN, 0});
    int ready = poll(pfds.data(), pfds.size(), 200);
    if (ready <= 0) continue;
    for (size_t i = 0; i < pending.size();) {
      bool done = false;
      if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
        char buf[16384];
        ssize_t n = recv(pending[i].fd, buf, sizeof(buf), 0);
        if (n > 0) pending[i].head.append(buf,
            static_cast<size_t>(n));
        else if (n == 0) done = true;
      }
      size_t split = pending[i].head.find("\r\n\r\n");
      if (split != std::string::npos) {
        if (pending[i].head.find(" 200") == std::string::npos ||
            pending[i].head.find(" 200") > split) {
          g_stats.err("sse-status");
          close(pending[i].fd);
        } else {
          streams.push_back({pending[i].fd,
              pending[i].head.substr(split + 4)});
          g_stats.sseOpen++;
        }
        done = true;
      } else if (pending[i].head.size() > 16384) {
        g_stats.err("sse-status");
        close(pending[i].fd);
        done = true;
      }
      if (done) {
        pending.erase(pending.begin() + i);
        pfds.erase(pfds.begin() + i);
      } else i++;
    }
  }
  for (auto& s : pending) {
    g_stats.err("sse-status");
    close(s.fd);
  }
  auto countEvents = [](Stream& s) {
    size_t at;
    while ((at = s.buf.find("\n\n")) != std::string::npos) {
      if (s.buf.compare(0, 6, "event:") == 0 ||
          s.buf.find("\nevent:") != std::string::npos)
        g_stats.sseEvents++;
      s.buf.erase(0, at + 2);
    }
    if (s.buf.size() > 262144) s.buf.clear();
  };
  for (auto& s : streams) countEvents(s);
  while (!g_stop && nowMs() < endAt && !streams.empty()) {
    std::vector<pollfd> pfds;
    for (auto& s : streams) pfds.push_back({s.fd, POLLIN, 0});
    int ready = poll(pfds.data(), pfds.size(), 200);
    if (ready <= 0) continue;
    for (size_t i = 0; i < streams.size(); i++) {
      if (!(pfds[i].revents & POLLIN)) continue;
      char buf[16384];
      ssize_t n = recv(streams[i].fd, buf, sizeof(buf), 0);
      if (n <= 0) continue;
      streams[i].buf.append(buf, static_cast<size_t>(n));
      countEvents(streams[i]);
    }
  }
  for (auto& s : streams) close(s.fd);
}

static int percentile(std::vector<int> v, double p) {
  if (v.empty()) return 0;
  std::sort(v.begin(), v.end());
  size_t at = static_cast<size_t>(p * (v.size() - 1));
  return v[at];
}
static std::string statusJson(const std::string& phase, long long startedAt) {
  std::vector<int> msgLat, loginLat;
  std::map<std::string, long long> errCopy;
  {
    std::lock_guard<std::mutex> lock(g_stats.mu);
    msgLat = g_stats.msgLatencyMs;
    loginLat = g_stats.loginLatencyMs;
    errCopy = g_stats.errByType;
  }
  int msgP50 = percentile(msgLat, 0.50);
  int msgP95 = percentile(msgLat, 0.95);
  int loginP50 = percentile(loginLat, 0.50);
  int loginP95 = percentile(loginLat, 0.95);
  std::string out = "{\"runId\":\"" + g_cfg.runId +
      "\",\"phase\":\"" + phase +
      "\",\"users\":" + std::to_string(g_cfg.users) +
      ",\"elapsedSec\":" + std::to_string((nowMs() - startedAt) / 1000) +
      ",\"signedUp\":" + std::to_string(g_stats.signedUp.load()) +
      ",\"signupFail\":" + std::to_string(g_stats.signupFail.load()) +
      ",\"loggedIn\":" + std::to_string(g_stats.loggedIn.load()) +
      ",\"loginFail\":" + std::to_string(g_stats.loginFail.load()) +
      ",\"joined\":" + std::to_string(g_stats.joined.load()) +
      ",\"messages\":" + std::to_string(g_stats.messages.load()) +
      ",\"messageFail\":" + std::to_string(g_stats.messageFail.load()) +
      ",\"dms\":" + std::to_string(g_stats.dms.load()) +
      ",\"typing\":" + std::to_string(g_stats.typing.load()) +
      ",\"reactions\":" + std::to_string(g_stats.reactions.load()) +
      ",\"sseOpen\":" + std::to_string(g_stats.sseOpen.load()) +
      ",\"sseEvents\":" + std::to_string(g_stats.sseEvents.load()) +
      ",\"voiceJoins\":" + std::to_string(g_stats.voiceJoins.load()) +
      ",\"voiceFrames\":" + std::to_string(g_stats.voiceFrames.load()) +
      ",\"voiceReceived\":" +
          std::to_string(g_stats.voiceReceived.load()) +
      ",\"voiceKind\":\"" + g_voiceKind +
      "\",\"errors\":" + std::to_string(g_stats.errors.load()) +
      ",\"msgP50Ms\":" + std::to_string(msgP50) +
      ",\"msgP95Ms\":" + std::to_string(msgP95) +
      ",\"loginP50Ms\":" +
std::to_string(loginP50) +
      ",\"loginP95Ms\":" +
std::to_string(loginP95) +
      ",\"errorsByType\":{";
  bool first = true;
  for (auto& kv : errCopy) {
    if (!first) out += ",";
    out += "\"" + kv.first + "\":" + std::to_string(kv.second);
    first = false;
  }
  out += "}}";
  return out;
}
static void writeStatus(const std::string& phase, long long startedAt) {
  if (g_cfg.statusFile.empty()) return;
  std::string tmp = g_cfg.statusFile + ".tmp";
  {
    std::ofstream out(tmp);
    out << statusJson(phase, startedAt) << "\n";
  }
  rename(tmp.c_str(), g_cfg.statusFile.c_str());
}
static bool stopFileHit() {
  if (g_cfg.stopFile.empty()) return false;
  struct stat st;
  return stat(g_cfg.stopFile.c_str(), &st) == 0;
}

static void usage() {
  std::cout <<
    "Hacko load tester, real users through real endpoints.\n"
    "  --url http://127.0.0.1:3000   server to test (only this one)\n"
    "  --users N        test users, default 100, up to 30000\n"
    "  --duration SEC   activity seconds after ramp, default 60\n"
    "  --ramp N         signups started per second, default 50\n"
    "  --msg-rate N     messages per user per minute, default 2\n"
    "  --voice N        concurrent voice users, rotated, default 24\n"
    "  --sse N          live streams held open cap, default 2000\n"
    "  --run-id ID      names users loadtest_<id>_<n>\n"
    "  --status-file F  write live counts JSON here\n"
    "  --stop-file F    stop cleanly when this file appears\n"
    "  --run-file F     save usernames and passwords, mode 600\n"
    "  --cleanup        delete this run users (admin login needed)\n"
    "  --admin-user U   admin username for --cleanup\n"
    "Token comes from HACKO_LOADTEST_TOKEN, set by the admin button.\n"
    "Without it normal rate limits apply, which is fine for small runs.\n";
}
int main(int argc, char** argv) {
  signal(SIGINT, onSignal);
  signal(SIGTERM, onSignal);
  signal(SIGPIPE, SIG_IGN);
  srand(static_cast<unsigned>(time(nullptr)) ^ getpid());
  std::string url = "http://127.0.0.1:3000";
  for (int i = 1; i < argc; i++) {
    std::string arg = argv[i];
    auto next = [&]() -> std::string {
      return i + 1 < argc ? argv[++i] : "";
    };
    if (arg == "--url") url = next();
    else if (arg == "--users") g_cfg.users = atoi(next().c_str());
    else if (arg == "--duration") g_cfg.durationSec = atoi(next().c_str());
    else if (arg == "--ramp") g_cfg.rampPerSec = atoi(next().c_str());
    else if (arg == "--msg-rate") g_cfg.msgPerMin = atof(next().c_str());
    else if (arg == "--voice") g_cfg.voiceUsers = atoi(next().c_str());
    else if (arg == "--sse") g_cfg.sseUsers = atoi(next().c_str());
    else if (arg == "--workers") g_cfg.workers = atoi(next().c_str());
    else if (arg == "--run-id") g_cfg.runId = next();
    else if (arg == "--status-file") g_cfg.statusFile = next();
    else if (arg == "--stop-file") g_cfg.stopFile = next();
    else if (arg == "--run-file") g_cfg.runFile = next();
    else if (arg == "--cleanup") g_cfg.cleanup = true;
    else if (arg == "--admin-user") g_cfg.adminUser = next();
    else if (arg == "--help" || arg == "-h") { usage(); return 0; }
    else { std::cerr << "Unknown option: " << arg << "\n"; usage(); return 2; }
  }
  // Parse http://host:port, plain HTTP only. The admin button runs
  // this on the server itself against localhost.
  std::string rest = url;
  if (rest.rfind("http://", 0) == 0) rest = rest.substr(7);
  else if (rest.rfind("https://", 0) == 0) {
    std::cerr << "Use the plain http address of the server itself, "
                 "for example http://127.0.0.1:3000\n";
    return 2;
  }
  size_t slash = rest.find('/');
  if (slash != std::string::npos) rest = rest.substr(0, slash);
  size_t colon = rest.rfind(':');
  if (colon != std::string::npos) {
    g_cfg.host = rest.substr(0, colon);
    g_cfg.port = atoi(rest.c_str() + colon + 1);
  } else g_cfg.host = rest;
  if (g_cfg.runId.empty()) g_cfg.runId = randomHex(3);
  g_cfg.users = std::max(1, std::min(30000, g_cfg.users));
  g_cfg.durationSec = std::max(1, std::min(3600, g_cfg.durationSec));
  g_cfg.rampPerSec = std::max(1, g_cfg.rampPerSec);
  g_cfg.voiceUsers = std::max(0, std::min(2000, g_cfg.voiceUsers));
  g_cfg.workers = std::max(1, std::min(512, g_cfg.workers));
  const char* tokenEnv = getenv("HACKO_LOADTEST_TOKEN");
  if (tokenEnv) g_cfg.token = tokenEnv;

  if (g_cfg.cleanup) {
    const char* pass = getenv(g_cfg.adminPassEnv.c_str());
    if (g_cfg.adminUser.empty() || !pass) {
      std::cerr << "Cleanup needs --admin-user and the admin password "
                   "in " << g_cfg.adminPassEnv << ".\n";
      return 2;
    }
    User admin;
    http(&admin, "GET", "/", "");
    HttpResult li = http(&admin, "POST", "/api/login",
        "{\"username\":\"" + jsonEsc(g_cfg.adminUser) +
        "\",\"password\":\"" + jsonEsc(pass) + "\"}");
    if (li.status != 200) {
      std::cerr << "Admin login failed, status " << li.status << ".\n";
      return 1;
    }
    HttpResult clean = http(&admin, "POST", "/api/admin/loadtest/cleanup",
        "{\"runId\":\"" + jsonEsc(g_cfg.runId) + "\"}");
    std::cout << "Cleanup status " << clean.status << ": "
              << clean.body << "\n";
    return clean.status == 200 ? 0 : 1;
  }

  loadEspeak();
  long long startedAt = nowMs();
  User probe;
  HttpResult healthBefore = http(&probe, "GET", "/api/health", "");
  std::cout << "Hacko load test run " << g_cfg.runId << ": " <<
      g_cfg.users << " users against http://" << g_cfg.host << ":" <<
      g_cfg.port << ", ramp " << g_cfg.rampPerSec << "/s, activity " <<
      g_cfg.durationSec << "s, voice " << g_cfg.voiceUsers <<
      " at a time (" << g_voiceKind << ").\n";
  std::cout << "Health before: status " << healthBefore.status << " " <<
      healthBefore.body.substr(0, 200) << "\n" << std::flush;

  g_users.resize(g_cfg.users);
  g_userBusy = std::vector<std::atomic<char>>(g_cfg.users);
  std::string runPassword = "Lt-" + randomHex(12);
  for (int i = 0; i < g_cfg.users; i++) {
    g_users[i].index = i;
    g_users[i].username = "loadtest_" + g_cfg.runId + "_" +
        std::to_string(i);
    g_users[i].password = runPassword + "-" + std::to_string(i);
  }
  if (!g_cfg.runFile.empty()) {
    int fd = open(g_cfg.runFile.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
      std::string lines = "runId " + g_cfg.runId + "\n";
      for (auto& u : g_users)
        lines += u.username + " " + u.password + "\n";
      (void)!write(fd, lines.data(), lines.size());
      close(fd);
      chmod(g_cfg.runFile.c_str(), 0600);
    }
  }

  // Ramp: workers pull users at the ramp rate, each does the full
  // signup, login, me, join path.
  std::atomic<int> nextUser{0};
  std::atomic<long long> rampGateUs{nowMs() * 1000};
  auto setupWorker = [&]() {
    while (!g_stop && !stopFileHit()) {
      int i = nextUser.fetch_add(1);
      if (i >= g_cfg.users) return;
      long long slotUs = rampGateUs.fetch_add(
          1000000LL / g_cfg.rampPerSec);
      long long wait = slotUs / 1000 - nowMs();
      if (wait > 0) sleepMs(static_cast<int>(std::min<long long>(wait, 5000)));
      setupUser(g_users[i]);
    }
  };
  std::atomic<int> phaseCode{0};  // 0 ramp, 1 activity
  std::thread statusThread([&]() {
    while (!g_stop) {
      writeStatus(phaseCode.load() == 0 ? "ramp" : "running",
                  startedAt);
      if (stopFileHit()) g_stop = true;
      sleepMs(1000);
    }
  });
  {
    std::vector<std::thread> pool;
    int n = std::min({g_cfg.workers, g_cfg.users, 32});
    for (int i = 0; i < n; i++) pool.emplace_back(setupWorker);
    for (auto& t : pool) t.join();
  }
  std::cout << "Ramp done: signed up " << g_stats.signedUp.load() <<
      ", logged in " << g_stats.loggedIn.load() << ", joined " <<
      g_stats.joined.load() << ", failures signup " <<
      g_stats.signupFail.load() << " login " << g_stats.loginFail.load() <<
      ".\n" << std::flush;

  phaseCode = 1;
  std::vector<User*> ready;
  for (auto& u : g_users) if (u.ready) ready.push_back(&u);
  long long endAt = nowMs() + g_cfg.durationSec * 1000LL;

  // Live streams for a subset, held the whole activity phase.
  std::thread sseThread;
  if (!ready.empty() && g_cfg.sseUsers > 0) {
    std::vector<User*> sseUsers(ready.begin(),
        ready.begin() + std::min<size_t>(ready.size(), g_cfg.sseUsers));
    sseThread = std::thread([sseUsers, endAt]() {
      sseLoop(sseUsers, endAt);
    });
  }
  // Voice: rotating slices, groups of 8 per relay call.
  std::thread voiceThread([&]() {
    if (g_cfg.voiceUsers <= 0 || ready.empty()) return;
    size_t cursor = 0;
    while (!g_stop && nowMs() < endAt) {
      int sliceSec = 15;
      long long remain = (endAt - nowMs()) / 1000;
      if (remain <= 0) break;
      sliceSec = static_cast<int>(std::min<long long>(sliceSec, remain));
      int count = std::min<int>(
          {g_cfg.voiceUsers, static_cast<int>(ready.size()), 256});
      std::vector<std::thread> pool;
      for (int i = 0; i < count; i++) {
        User* u = ready[(cursor + i) % ready.size()];
        int group = i / 8;
        pool.emplace_back([u, group, sliceSec]() {
          voiceSlice(*u, group, sliceSec);
        });
      }
      for (auto& t : pool) t.join();
      cursor += count;
    }
  });
  // Typing and messages spread across the activity phase.
  {
    double intervalMs = g_cfg.msgPerMin > 0
        ? 60000.0 / g_cfg.msgPerMin : 1e9;
    std::mt19937 rng(static_cast<unsigned>(startedAt));
    for (User* u : ready)
      u->nextMsgAt = nowMs() + static_cast<long long>(
          std::uniform_real_distribution<double>(0, intervalMs)(rng));
    std::atomic<int> rngSeed{0};
    std::atomic<size_t> cursor{0};
    auto actionWorker = [&]() {
      while (!g_stop && nowMs() < endAt) {
        size_t i = cursor.fetch_add(1) % std::max<size_t>(ready.size(), 1);
        if (ready.empty()) return;
        User* u = ready[i];
        char expected = 0;
        if (nowMs() >= u->nextMsgAt &&
            g_userBusy[u->index].compare_exchange_strong(expected, 1)) {
          thread_local std::mt19937 localRng(
              static_cast<unsigned>(startedAt) +
              rngSeed.fetch_add(7919));
          u->nextMsgAt = nowMs() + static_cast<long long>(intervalMs *
              std::uniform_real_distribution<double>(0.6, 1.4)(localRng));
          userAction(*u);
          g_userBusy[u->index] = 0;
        } else sleepMs(30);
      }
    };
    std::vector<std::thread> pool;
    int n = std::min<int>(g_cfg.workers, std::max<size_t>(ready.size(), 1));
    for (int i = 0; i < n; i++) pool.emplace_back(actionWorker);
    for (auto& t : pool) t.join();
  }
  if (voiceThread.joinable()) voiceThread.join();
  if (sseThread.joinable()) sseThread.join();
  g_stop = true;
  if (statusThread.joinable()) statusThread.join();

  User probe2;
  HttpResult healthAfter = http(&probe2, "GET", "/api/health", "");
  writeStatus(g_stats.loggedIn.load() > 0 &&
              nowMs() >= endAt - 1000 ? "done" : "stopped",
              startedAt);
  std::cout << "Load test done in " << (nowMs() - startedAt) / 1000 <<
      "s. Users " << g_cfg.users << ", signed up " <<
      g_stats.signedUp.load() << ", logged in " << g_stats.loggedIn.load() <<
      ", joined " << g_stats.joined.load() << ".\n";
  std::cout << "Messages " << g_stats.messages.load() << " ok, " <<
      g_stats.messageFail.load() << " failed, DMs " << g_stats.dms.load() <<
      ", typing " << g_stats.typing.load() << ", reactions " <<
      g_stats.reactions.load() << ".\n";
  std::cout << "Live streams " << g_stats.sseOpen.load() << " open, " <<
      g_stats.sseEvents.load() << " events seen.\n";
  std::cout << "Voice (" << g_voiceKind << "): joins " <<
      g_stats.voiceJoins.load() << ", frames sent " <<
      g_stats.voiceFrames.load() << ", frames heard " <<
      g_stats.voiceReceived.load() << ".\n";
  std::cout << "Latency ms: message p50 " <<
      percentile(g_stats.msgLatencyMs, 0.50) << " p95 " <<
      percentile(g_stats.msgLatencyMs, 0.95) << ", login p50 " <<
      percentile(g_stats.loginLatencyMs, 0.50) << " p95 " <<
      percentile(g_stats.loginLatencyMs, 0.95) << ".\n";
  std::cout << "Errors " << g_stats.errors.load();
  for (auto& kv : g_stats.errByType)
    std::cout << " " << kv.first << "=" << kv.second;
  std::cout << "\nHealth after: status " << healthAfter.status << " " <<
      healthAfter.body.substr(0, 200) << "\n";
  std::cout << "Test users stay until cleanup: admin Load test, "
               "Clean up run " << g_cfg.runId << ".\n";
  return g_stats.loggedIn.load() > 0 ? 0 : 1;
}
