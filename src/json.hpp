#pragma once
// Strict JSON value, parser and writer.
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

// Strict JSON value, parser and writer.
struct Json {
  enum Type { Null, Bool, Num, Str, Arr, Obj } type = Null;
  bool b = false;
  double num = 0;
  std::string str;
  std::vector<Json> arr;
  std::vector<std::pair<std::string, Json>> obj;
  static Json boolean(bool v) { Json j; j.type = Bool; j.b = v; return j; }
  static Json number(double v) { Json j; j.type = Num; j.num = v; return j; }
  static Json string(const std::string& v) { Json j; j.type = Str; j.str = v; return j; }
  static Json array() { Json j; j.type = Arr; return j; }
  static Json object() { Json j; j.type = Obj; return j; }
  const Json* find(const std::string& key) const {
    if (type != Obj) return nullptr;
    for (auto& kv : obj) if (kv.first == key) return &kv.second;
    return nullptr;
  }
  void set(const std::string& key, Json value) {
    for (auto& kv : obj) if (kv.first == key) { kv.second = std::move(value); return; }
    obj.emplace_back(key, std::move(value));
  }
  std::string getStr(const std::string& key, const std::string& dflt = "") const {
    const Json* v = find(key);
    return (v && v->type == Str) ? v->str : dflt;
  }
  long long getInt(const std::string& key, long long dflt = 0) const {
    const Json* v = find(key);
    return (v && v->type == Num) ? static_cast<long long>(v->num) : dflt;
  }
  bool getBool(const std::string& key, bool dflt = false) const {
    const Json* v = find(key);
    return (v && v->type == Bool) ? v->b : dflt;
  }
};
static bool validUtf8(const std::string& s) {
  size_t i = 0;
  while (i < s.size()) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80) { i++; continue; }
    size_t extra; uint32_t cp, minCp;
    if ((c & 0xE0) == 0xC0) { extra = 1; cp = c & 0x1F; minCp = 0x80; }
    else if ((c & 0xF0) == 0xE0) { extra = 2; cp = c & 0x0F; minCp = 0x800; }
    else if ((c & 0xF8) == 0xF0) { extra = 3; cp = c & 0x07; minCp = 0x10000; }
    else return false;
    if (i + extra >= s.size()) return false;
    for (size_t j = 1; j <= extra; j++) {
      unsigned char cc = static_cast<unsigned char>(s[i + j]);
      if ((cc & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (cc & 0x3F);
    }
    if (cp < minCp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
    i += extra + 1;
  }
  return true;
}
static void appendUtf8(std::string& out, uint32_t cp) {
  if (cp < 0x80) out += static_cast<char>(cp);
  else if (cp < 0x800) {
    out += static_cast<char>(0xC0 | (cp >> 6));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  } else if (cp < 0x10000) {
    out += static_cast<char>(0xE0 | (cp >> 12));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  } else {
    out += static_cast<char>(0xF0 | (cp >> 18));
    out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  }
}
class JsonParser {
 public:
  explicit JsonParser(const std::string& s) : s_(s) {}
  bool parse(Json& out) {
    skipWs();
    if (!parseValue(out, 0)) return false;
    skipWs();
    return pos_ == s_.size();
  }
 private:
  const std::string& s_;
  size_t pos_ = 0;
  void skipWs() {
    while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' ||
           s_[pos_] == '\n' || s_[pos_] == '\r')) pos_++;
  }
  bool consume(const char* word) {
    size_t n = std::strlen(word);
    if (s_.compare(pos_, n, word) == 0) { pos_ += n; return true; }
    return false;
  }
  bool parseValue(Json& out, int depth) {
    if (depth > 32 || pos_ >= s_.size()) return false;
    char c = s_[pos_];
    if (c == '{') {
      pos_++; out = Json::object(); skipWs();
      if (pos_ < s_.size() && s_[pos_] == '}') { pos_++; return true; }
      while (true) {
        skipWs();
        std::string key;
        if (!parseString(key)) return false;
        if (out.find(key)) return false;
        skipWs();
        if (pos_ >= s_.size() || s_[pos_] != ':') return false;
        pos_++; skipWs();
        Json value;
        if (!parseValue(value, depth + 1)) return false;
        out.obj.emplace_back(key, std::move(value));
        if (out.obj.size() > 512) return false;
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == ',') { pos_++; continue; }
        if (pos_ < s_.size() && s_[pos_] == '}') { pos_++; return true; }
        return false;
      }
    }
    if (c == '[') {
      pos_++; out = Json::array(); skipWs();
      if (pos_ < s_.size() && s_[pos_] == ']') { pos_++; return true; }
      while (true) {
        skipWs();
        Json value;
        if (!parseValue(value, depth + 1)) return false;
        out.arr.push_back(std::move(value));
        if (out.arr.size() > 100000) return false;
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == ',') { pos_++; continue; }
        if (pos_ < s_.size() && s_[pos_] == ']') { pos_++; return true; }
        return false;
      }
    }
    if (c == '"') {
      std::string v;
      if (!parseString(v)) return false;
      out = Json::string(v);
      return true;
    }
    if (consume("true")) { out = Json::boolean(true); return true; }
    if (consume("false")) { out = Json::boolean(false); return true; }
    if (consume("null")) { out = Json(); return true; }
    return parseNumber(out);
  }
  bool parseHex4(uint32_t& cp) {
    if (pos_ + 4 > s_.size()) return false;
    cp = 0;
    for (int i = 0; i < 4; i++) {
      char c = s_[pos_++];
      cp <<= 4;
      if (c >= '0' && c <= '9') cp |= static_cast<uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') cp |= static_cast<uint32_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') cp |= static_cast<uint32_t>(c - 'A' + 10);
      else return false;
    }
    return true;
  }
  bool parseString(std::string& out) {
    if (pos_ >= s_.size() || s_[pos_] != '"') return false;
    pos_++;
    out.clear();
    while (pos_ < s_.size()) {
      unsigned char c = static_cast<unsigned char>(s_[pos_++]);
      if (c == '"') return validUtf8(out);
      if (c < 0x20) return false;
      if (c == '\\') {
        if (pos_ >= s_.size()) return false;
        char e = s_[pos_++];
        switch (e) {
          case '"': out += '"'; break;
          case '\\': out += '\\'; break;
          case '/': out += '/'; break;
          case 'b': out += '\b'; break;
          case 'f': out += '\f'; break;
          case 'n': out += '\n'; break;
          case 'r': out += '\r'; break;
          case 't': out += '\t'; break;
          case 'u': {
            uint32_t cp;
            if (!parseHex4(cp)) return false;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
              if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') return false;
              pos_ += 2;
              uint32_t lo;
              if (!parseHex4(lo)) return false;
              if (lo < 0xDC00 || lo > 0xDFFF) return false;
              cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) return false;
            appendUtf8(out, cp);
            break;
          }
          default: return false;
        }
      } else {
        out += static_cast<char>(c);
      }
      if (out.size() > 8 * 1024 * 1024) return false;
    }
    return false;
  }
  bool parseNumber(Json& out) {
    size_t start = pos_;
    if (pos_ < s_.size() && s_[pos_] == '-') pos_++;
    if (pos_ >= s_.size()) return false;
    if (s_[pos_] == '0') pos_++;
    else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') pos_++;
    } else return false;
    if (pos_ < s_.size() && s_[pos_] == '.') {
      pos_++;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') pos_++;
    }
    if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
      pos_++;
      if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) pos_++;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') pos_++;
    }
    double v = std::strtod(s_.substr(start, pos_ - start).c_str(), nullptr);
    if (!std::isfinite(v)) return false;
    out = Json::number(v);
    return true;
  }
};
static std::string jsonEscape(const std::string& s) {
  std::string out = "\"";
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else out += static_cast<char>(c);
    }
  }
  out += '"';
  return out;
}
static std::string jsonStringify(const Json& j) {
  switch (j.type) {
    case Json::Null: return "null";
    case Json::Bool: return j.b ? "true" : "false";
    case Json::Num: {
      if (j.num == std::floor(j.num) && std::fabs(j.num) < 9e15)
        return std::to_string(static_cast<long long>(j.num));
      char buf[40];
      std::snprintf(buf, sizeof(buf), "%.17g", j.num);
      return buf;
    }
    case Json::Str: return jsonEscape(j.str);
    case Json::Arr: {
      std::string out = "[";
      for (size_t i = 0; i < j.arr.size(); i++) {
        if (i) out += ',';
        out += jsonStringify(j.arr[i]);
      }
      return out + "]";
    }
    case Json::Obj: {
      std::string out = "{";
      for (size_t i = 0; i < j.obj.size(); i++) {
        if (i) out += ',';
        out += jsonEscape(j.obj[i].first);
        out += ':';
        out += jsonStringify(j.obj[i].second);
      }
      return out + "}";
    }
  }
  return "null";
}

