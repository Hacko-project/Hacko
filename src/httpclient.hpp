#pragma once
// Small HTTP and HTTPS client for unfurl and OIDC. Connects to the
// resolved address it checked (pinned), sends Host and TLS SNI for the
// real hostname, and verifies certificates unless told not to. Private
// addresses are refused unless the caller allows them (admin set OIDC
// issuers and test flags only).
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <netdb.h>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>
#include <openssl/ssl.h>
#include <openssl/err.h>

namespace hc {

static std::string lower(std::string s) {
  for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  return s;
}
static std::string trim(const std::string& s) {
  size_t a = 0, b = s.size();
  while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' ||
                   s[b - 1] == '\n')) b--;
  return s.substr(a, b - a);
}
static long long nowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
}

struct Url {
  std::string scheme;  // http or https
  std::string host;    // hostname or IP literal, no brackets
  bool hostIsIpv6 = false;
  int port = 0;
  std::string path = "/";  // path and query
  std::string authority() const {
    std::string h = hostIsIpv6 ? "[" + host + "]" : host;
    int dflt = scheme == "https" ? 443 : 80;
    if (port != dflt) h += ":" + std::to_string(port);
    return h;
  }
  std::string str() const { return scheme + "://" + authority() + path; }
};

static bool parseUrl(const std::string& url, Url& out) {
  if (url.size() > 4096) return false;
  for (unsigned char c : url) if (c < 0x20 || c == 0x7f || c == ' ') return false;
  size_t schemeEnd = url.find("://");
  if (schemeEnd == std::string::npos) return false;
  out.scheme = lower(url.substr(0, schemeEnd));
  if (out.scheme != "http" && out.scheme != "https") return false;
  std::string rest = url.substr(schemeEnd + 3);
  size_t slash = rest.find_first_of("/?#");
  std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
  std::string path = slash == std::string::npos ? "/" : rest.substr(slash);
  if (path.empty() || path[0] == '#') path = "/";
  if (path[0] == '?') path = "/" + path;
  size_t hash = path.find('#');
  if (hash != std::string::npos) path = path.substr(0, hash);
  if (path.empty()) path = "/";
  if (authority.empty() || authority.find('@') != std::string::npos) return false;
  out.port = out.scheme == "https" ? 443 : 80;
  out.hostIsIpv6 = false;
  if (authority[0] == '[') {
    size_t close = authority.find(']');
    if (close == std::string::npos) return false;
    out.host = authority.substr(1, close - 1);
    out.hostIsIpv6 = true;
    std::string tail = authority.substr(close + 1);
    if (!tail.empty()) {
      if (tail[0] != ':') return false;
      std::string portText = tail.substr(1);
      if (portText.empty() || portText.size() > 5) return false;
      for (char c : portText) if (c < '0' || c > '9') return false;
      out.port = std::atoi(portText.c_str());
    }
  } else {
    size_t colon = authority.rfind(':');
    out.host = authority;
    if (colon != std::string::npos) {
      out.host = authority.substr(0, colon);
      std::string portText = authority.substr(colon + 1);
      if (portText.empty() || portText.size() > 5) return false;
      for (char c : portText) if (c < '0' || c > '9') return false;
      out.port = std::atoi(portText.c_str());
    }
  }
  if (out.host.empty() || out.host.size() > 253) return false;
  if (out.port < 1 || out.port > 65535) return false;
  for (char c : out.host) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '.' || c == ':' ||
              c == '_';
    if (!ok) return false;
  }
  out.path = path;
  return true;
}

// Resolves a redirect Location against the current URL.
static bool resolveRedirect(const Url& base, const std::string& location,
                            Url& out) {
  std::string loc = trim(location);
  if (loc.empty() || loc.size() > 4096) return false;
  if (loc.rfind("http://", 0) == 0 || loc.rfind("https://", 0) == 0)
    return parseUrl(loc, out);
  if (loc.rfind("//", 0) == 0)
    return parseUrl(base.scheme + ":" + loc, out);
  out = base;
  if (loc[0] == '/') {
    out.path = loc;
  } else if (loc[0] == '?') {
    size_t q = base.path.find('?');
    out.path = (q == std::string::npos ? base.path : base.path.substr(0, q)) + loc;
  } else {
    size_t slash = base.path.rfind('/');
    std::string dir = slash == std::string::npos ? "/" : base.path.substr(0, slash + 1);
    out.path = dir + loc;
  }
  size_t hash = out.path.find('#');
  if (hash != std::string::npos) out.path = out.path.substr(0, hash);
  if (out.path.empty()) out.path = "/";
  return true;
}

static bool isPrivateIpv4(uint32_t ip) {  // host byte order
  uint32_t a = ip >> 24, b = (ip >> 16) & 0xff, c = (ip >> 8) & 0xff;
  if (a == 0 || a == 10 || a == 127) return true;
  if (a == 172 && b >= 16 && b <= 31) return true;
  if (a == 192 && b == 168) return true;
  if (a == 169 && b == 254) return true;             // link local
  if (a == 100 && b >= 64 && b <= 127) return true;  // CGNAT
  if (a == 192 && b == 0 && c == 0) return true;     // IETF special
  if (a == 192 && b == 0 && c == 2) return true;     // TEST-NET-1
  if (a == 198 && b == 51 && c == 100) return true;  // TEST-NET-2
  if (a == 203 && b == 0 && c == 113) return true;   // TEST-NET-3
  if (a == 198 && (b == 18 || b == 19)) return true; // benchmarking
  if (a >= 224) return true;                         // multicast, reserved
  return false;
}
static bool isPrivateIpv6(const unsigned char* ip) {
  bool allZero = true;
  for (int i = 0; i < 16; i++) if (ip[i]) allZero = false;
  if (allZero) return true;                                     // ::
  bool loopback = ip[15] == 1;
  for (int i = 0; i < 15; i++) if (ip[i]) loopback = false;
  if (loopback) return true;                                    // ::1
  if (ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) return true;     // fe80::/10
  if ((ip[0] & 0xfe) == 0xfc) return true;                      // fc00::/7
  if (ip[0] == 0xff) return true;                               // multicast
  if (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d &&
      ip[3] == 0xb8) return true;                               // documentation
  // IPv4 mapped ::ffff:a.b.c.d and compatible ::a.b.c.d
  bool mapped = true;
  for (int i = 0; i < 10; i++) if (ip[i]) mapped = false;
  if (mapped && ip[10] == 0xff && ip[11] == 0xff) {
    uint32_t v4 = (uint32_t(ip[12]) << 24) | (uint32_t(ip[13]) << 16) |
                  (uint32_t(ip[14]) << 8) | uint32_t(ip[15]);
    return isPrivateIpv4(v4);
  }
  return false;
}
static bool isPrivateAddr(const sockaddr* addr) {
  if (addr->sa_family == AF_INET) {
    const sockaddr_in* sin = reinterpret_cast<const sockaddr_in*>(addr);
    return isPrivateIpv4(ntohl(sin->sin_addr.s_addr));
  }
  if (addr->sa_family == AF_INET6) {
    const sockaddr_in6* sin6 = reinterpret_cast<const sockaddr_in6*>(addr);
    return isPrivateIpv6(sin6->sin6_addr.s6_addr);
  }
  return true;
}

struct Options {
  bool allowPrivate = false;
  // Unfurl: only the standard port for the scheme (80 http, 443
  // https), checked on the first URL and every redirect hop.
  bool standardPortsOnly = false;
  // Web push: https on port 443 only.
  bool httpsPortOnly = false;
  bool verifyTls = true;
  size_t maxBodyBytes = 256 * 1024;
  int timeoutSec = 5;
  int maxRedirects = 3;
};
struct Result {
  int status = 0;
  std::map<std::string, std::string> headers;  // lower case names
  std::string body;
  std::string finalUrl;
  std::string error;  // plain text, empty on success
};

static bool sendAll(int fd, SSL* ssl, const std::string& data) {
  size_t sent = 0;
  while (sent < data.size()) {
    int n;
    if (ssl) {
      n = SSL_write(ssl, data.data() + sent,
                    static_cast<int>(data.size() - sent));
      if (n <= 0) return false;
    } else {
      ssize_t r = send(fd, data.data() + sent, data.size() - sent, 0);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) return false;
      n = static_cast<int>(r);
    }
    sent += static_cast<size_t>(n);
  }
  return true;
}

// One request, no redirect following. Fills result or result.error.
static void requestOnce(const std::string& method, const Url& url,
                        const std::vector<std::pair<std::string, std::string>>& headers,
                        const std::string& body, const Options& opts,
                        Result& result) {
  result = Result();
  result.finalUrl = url.str();
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* results = nullptr;
  std::string portText = std::to_string(url.port);
  if (getaddrinfo(url.host.c_str(), portText.c_str(), &hints, &results) != 0 ||
      !results) {
    result.error = "That link could not be reached.";
    return;
  }
  // Every resolved address must pass the private check, then connect to
  // the first one. The name is never resolved a second time.
  sockaddr_storage target{};
  socklen_t targetLen = 0;
  bool haveTarget = false;
  for (addrinfo* ai = results; ai; ai = ai->ai_next) {
    if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
    if (!opts.allowPrivate && isPrivateAddr(ai->ai_addr)) {
      freeaddrinfo(results);
      result.error = "That link points to a private address.";
      return;
    }
    if (!haveTarget) {
      std::memcpy(&target, ai->ai_addr, ai->ai_addrlen);
      targetLen = ai->ai_addrlen;
      haveTarget = true;
    }
  }
  freeaddrinfo(results);
  if (!haveTarget) {
    result.error = "That link could not be reached.";
    return;
  }
  int fd = socket(target.ss_family, SOCK_STREAM, 0);
  if (fd < 0) {
    result.error = "That link could not be reached.";
    return;
  }
  timeval tv{opts.timeoutSec, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  int rc = connect(fd, reinterpret_cast<sockaddr*>(&target), targetLen);
  if (rc != 0 && errno == EINPROGRESS) {
    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(fd, &wfds);
    timeval wait{opts.timeoutSec, 0};
    if (select(fd + 1, nullptr, &wfds, nullptr, &wait) <= 0) rc = -1;
    else {
      int err = 0;
      socklen_t len = sizeof(err);
      getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
      rc = err == 0 ? 0 : -1;
    }
  }
  fcntl(fd, F_SETFL, flags);
  if (rc != 0) {
    close(fd);
    result.error = "That link could not be reached.";
    return;
  }
  SSL_CTX* ctx = nullptr;
  SSL* ssl = nullptr;
  if (url.scheme == "https") {
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
      close(fd);
      result.error = "That link could not be reached.";
      return;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (opts.verifyTls) {
      SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
      SSL_CTX_set_default_verify_paths(ctx);
    }
    ssl = SSL_new(ctx);
    if (!ssl) {
      SSL_CTX_free(ctx);
      close(fd);
      result.error = "That link could not be reached.";
      return;
    }
    // SNI and hostname check use the name, not the pinned address.
    SSL_set_tlsext_host_name(ssl, url.host.c_str());
    if (opts.verifyTls) SSL_set1_host(ssl, url.host.c_str());
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) {
      SSL_free(ssl);
      SSL_CTX_free(ctx);
      close(fd);
      result.error = opts.verifyTls
          ? "That link has a certificate that could not be verified."
          : "That link could not be reached.";
      return;
    }
  }
  auto cleanup = [&]() {
    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
    if (ctx) SSL_CTX_free(ctx);
    close(fd);
  };
  std::string request = method + " " + url.path + " HTTP/1.1\r\n";
  request += "Host: " + url.authority() + "\r\n";
  request += "User-Agent: Hacko\r\n";
  request += "Accept-Encoding: identity\r\n";
  request += "Connection: close\r\n";
  bool hasContentType = false;
  for (auto& h : headers) {
    if (lower(h.first) == "content-type") hasContentType = true;
    request += h.first + ": " + h.second + "\r\n";
  }
  if (!body.empty() || method == "POST" || method == "PUT" || method == "PATCH") {
    if (!hasContentType) request += "Content-Type: application/octet-stream\r\n";
    request += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  }
  request += "\r\n";
  request += body;
  if (!sendAll(fd, ssl, request)) {
    cleanup();
    result.error = "That link could not be reached.";
    return;
  }
  std::string raw;
  size_t rawCap = opts.maxBodyBytes + 64 * 1024;
  long long deadline = nowMs() + static_cast<long long>(opts.timeoutSec) * 1000;
  char buf[16384];
  while (raw.size() < rawCap && nowMs() < deadline) {
    int n;
    if (ssl) {
      n = SSL_read(ssl, buf, sizeof(buf));
      if (n <= 0) break;
    } else {
      ssize_t r = recv(fd, buf, sizeof(buf), 0);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) break;
      n = static_cast<int>(r);
    }
    raw.append(buf, static_cast<size_t>(n));
    // Stop early once a content-length body is complete.
    size_t headerEnd = raw.find("\r\n\r\n");
    if (headerEnd != std::string::npos) {
      std::string head = lower(raw.substr(0, headerEnd));
      size_t clPos = head.find("content-length:");
      if (clPos != std::string::npos &&
          head.find("transfer-encoding:") == std::string::npos) {
        long long want = std::atoll(head.c_str() + clPos + 15);
        if (want >= 0 &&
            raw.size() >= headerEnd + 4 + static_cast<size_t>(want))
          break;
      }
    }
  }
  cleanup();
  size_t headerEnd = raw.find("\r\n\r\n");
  if (headerEnd == std::string::npos || headerEnd > 64 * 1024) {
    result.error = "That link could not be read.";
    return;
  }
  std::string head = raw.substr(0, headerEnd);
  std::string rest = raw.substr(headerEnd + 4);
  int status = 0;
  if (std::sscanf(head.c_str(), "HTTP/%*s %d", &status) != 1 || status < 100 ||
      status > 599) {
    result.error = "That link could not be read.";
    return;
  }
  result.status = status;
  size_t linePos = head.find("\r\n");
  linePos = linePos == std::string::npos ? head.size() : linePos + 2;
  while (linePos < head.size()) {
    size_t end = head.find("\r\n", linePos);
    std::string line = head.substr(
        linePos, end == std::string::npos ? std::string::npos : end - linePos);
    size_t colon = line.find(':');
    if (colon != std::string::npos)
      result.headers[lower(trim(line.substr(0, colon)))] =
          trim(line.substr(colon + 1));
    if (end == std::string::npos) break;
    linePos = end + 2;
  }
  std::string encoding = lower(result.headers["transfer-encoding"]);
  if (encoding.find("chunked") != std::string::npos) {
    std::string decoded;
    size_t pos = 0;
    bool ok = true;
    while (pos < rest.size()) {
      size_t eol = rest.find("\r\n", pos);
      if (eol == std::string::npos) { ok = false; break; }
      std::string sizeText = trim(rest.substr(pos, eol - pos));
      size_t semi = sizeText.find(';');
      if (semi != std::string::npos) sizeText = sizeText.substr(0, semi);
      char* endPtr = nullptr;
      long chunk = std::strtol(sizeText.c_str(), &endPtr, 16);
      if (!endPtr || *endPtr != '\0' || chunk < 0) { ok = false; break; }
      pos = eol + 2;
      if (chunk == 0) break;
      if (pos + static_cast<size_t>(chunk) > rest.size()) {
        // Truncated by the cap: take what arrived.
        decoded += rest.substr(pos);
        break;
      }
      decoded += rest.substr(pos, static_cast<size_t>(chunk));
      pos += static_cast<size_t>(chunk) + 2;  // chunk plus CRLF
      if (decoded.size() > opts.maxBodyBytes) break;
    }
    if (!ok && decoded.empty()) {
      result.error = "That link could not be read.";
      return;
    }
    result.body = decoded;
  } else {
    result.body = rest;
  }
  if (result.body.size() > opts.maxBodyBytes)
    result.body.resize(opts.maxBodyBytes);
}

// Follows redirects up to opts.maxRedirects, rechecking every hop.
// 303 and 301/302 for non-GET drop to GET with no body, per HTTP rules.
static Result request(const std::string& method, const std::string& urlText,
                      const std::vector<std::pair<std::string, std::string>>& headers,
                      const std::string& body, const Options& opts) {
  Result result;
  Url url;
  if (!parseUrl(urlText, url)) {
    result.error = "That link is not valid.";
    return result;
  }
  std::string currentMethod = method;
  std::string currentBody = body;
  for (int hop = 0; hop <= opts.maxRedirects; hop++) {
    if (opts.httpsPortOnly && (url.scheme != "https" || url.port != 443)) {
      result.error = "That link uses a port that is not allowed.";
      return result;
    }
    if (opts.standardPortsOnly &&
        !((url.scheme == "http" && url.port == 80) ||
          (url.scheme == "https" && url.port == 443))) {
      result.error = "That link uses a port that is not allowed.";
      return result;
    }
    requestOnce(currentMethod, url, headers, currentBody, opts, result);
    if (!result.error.empty()) return result;
    bool redirect = result.status == 301 || result.status == 302 ||
                    result.status == 303 || result.status == 307 ||
                    result.status == 308;
    if (!redirect) return result;
    std::string location = result.headers["location"];
    if (location.empty()) return result;
    if (hop == opts.maxRedirects) {
      result.error = "That link redirected too many times.";
      return result;
    }
    Url next;
    if (!resolveRedirect(url, location, next)) {
      result.error = "That link could not be read.";
      return result;
    }
    if (result.status == 303 ||
        ((result.status == 301 || result.status == 302) &&
         currentMethod != "GET" && currentMethod != "HEAD")) {
      currentMethod = "GET";
      currentBody.clear();
    }
    url = next;
  }
  result.error = "That link redirected too many times.";
  return result;
}

}  // namespace hc
