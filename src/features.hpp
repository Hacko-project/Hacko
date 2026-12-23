#pragma once
// Helpers for newer features: SHA-1 and HMAC-SHA1 for TOTP, base32.
#include <cstdint>
#include <cstring>
#include <string>
#include "crypto.hpp"

class Sha1 {
 public:
  Sha1() { reset(); }
  void reset() {
    h_[0] = 0x67452301; h_[1] = 0xEFCDAB89; h_[2] = 0x98BADCFE;
    h_[3] = 0x10325476; h_[4] = 0xC3D2E1F0;
    bufLen_ = 0; totalLen_ = 0;
  }
  void update(const unsigned char* data, size_t len) {
    totalLen_ += len;
    while (len > 0) {
      size_t take = std::min(len, sizeof(buf_) - bufLen_);
      std::memcpy(buf_ + bufLen_, data, take);
      bufLen_ += take; data += take; len -= take;
      if (bufLen_ == sizeof(buf_)) { transform(buf_); bufLen_ = 0; }
    }
  }
  void update(const std::string& s) {
    update(reinterpret_cast<const unsigned char*>(s.data()), s.size());
  }
  std::string finish() {
    uint64_t bits = totalLen_ * 8;
    unsigned char pad = 0x80;
    updatePad(&pad, 1);
    unsigned char zero = 0;
    while (bufLen_ != 56) updatePad(&zero, 1);
    unsigned char lenBuf[8];
    for (int i = 0; i < 8; i++)
      lenBuf[i] = static_cast<unsigned char>(bits >> (56 - i * 8));
    updatePad(lenBuf, 8);
    std::string out(20, '\0');
    for (int i = 0; i < 5; i++) {
      out[i * 4] = static_cast<char>(h_[i] >> 24);
      out[i * 4 + 1] = static_cast<char>(h_[i] >> 16);
      out[i * 4 + 2] = static_cast<char>(h_[i] >> 8);
      out[i * 4 + 3] = static_cast<char>(h_[i]);
    }
    return out;
  }
 private:
  void updatePad(const unsigned char* data, size_t len) {
    while (len > 0) {
      size_t take = std::min(len, sizeof(buf_) - bufLen_);
      std::memcpy(buf_ + bufLen_, data, take);
      bufLen_ += take; data += take; len -= take;
      if (bufLen_ == sizeof(buf_)) { transform(buf_); bufLen_ = 0; }
    }
  }
  static uint32_t rol(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
  void transform(const unsigned char* block) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
      w[i] = (uint32_t(block[i * 4]) << 24) | (uint32_t(block[i * 4 + 1]) << 16) |
             (uint32_t(block[i * 4 + 2]) << 8) | uint32_t(block[i * 4 + 3]);
    for (int i = 16; i < 80; i++)
      w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4];
    for (int i = 0; i < 80; i++) {
      uint32_t f, k;
      if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
      else { f = b ^ c ^ d; k = 0xCA62C1D6; }
      uint32_t tmp = rol(a, 5) + f + e + k + w[i];
      e = d; d = c; c = rol(b, 30); b = a; a = tmp;
    }
    h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e;
  }
  uint32_t h_[5];
  unsigned char buf_[64];
  size_t bufLen_;
  uint64_t totalLen_;
};
static std::string sha1(const std::string& s) { Sha1 h; h.update(s); return h.finish(); }
static std::string hmacSha1(const std::string& key, const std::string& msg) {
  std::string k = key.size() > 64 ? sha1(key) : key;
  k.resize(64, '\0');
  std::string inner, outer;
  for (int i = 0; i < 64; i++) {
    inner += static_cast<char>(static_cast<unsigned char>(k[i]) ^ 0x36);
    outer += static_cast<char>(static_cast<unsigned char>(k[i]) ^ 0x5c);
  }
  Sha1 h1; h1.update(inner); h1.update(msg);
  Sha1 h2; h2.update(outer); h2.update(h1.finish());
  return h2.finish();
}
static std::string base32Encode(const std::string& in) {
  static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::string out;
  int buffer = 0, bits = 0;
  for (unsigned char c : in) {
    buffer = (buffer << 8) | c;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += t[(buffer >> bits) & 31];
    }
  }
  if (bits > 0) out += t[(buffer << (5 - bits)) & 31];
  return out;
}
static bool base32Decode(const std::string& in, std::string& out) {
  out.clear();
  int buffer = 0, bits = 0;
  for (char c : in) {
    if (c == '=' || c == ' ' || c == '-') continue;
    int v;
    if (c >= 'A' && c <= 'Z') v = c - 'A';
    else if (c >= 'a' && c <= 'z') v = c - 'a';
    else if (c >= '2' && c <= '7') v = c - '2' + 26;
    else return false;
    buffer = (buffer << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out += static_cast<char>((buffer >> bits) & 0xff);
    }
  }
  return !out.empty();
}
// TOTP, SHA1, 30 second step, 6 digits. Window of one step either side.
static std::string totpCodeAt(const std::string& secretBytes, long long counter) {
  std::string msg(8, '\0');
  for (int i = 7; i >= 0; i--) {
    msg[static_cast<size_t>(i)] = static_cast<char>(counter & 0xff);
    counter >>= 8;
  }
  std::string hash = hmacSha1(secretBytes, msg);
  int offset = static_cast<unsigned char>(hash[19]) & 0x0f;
  uint32_t binary =
      ((static_cast<uint32_t>(static_cast<unsigned char>(hash[offset])) & 0x7f) << 24) |
      (static_cast<uint32_t>(static_cast<unsigned char>(hash[offset + 1])) << 16) |
      (static_cast<uint32_t>(static_cast<unsigned char>(hash[offset + 2])) << 8) |
      static_cast<uint32_t>(static_cast<unsigned char>(hash[offset + 3]));
  char buf[8];
  std::snprintf(buf, sizeof(buf), "%06u", binary % 1000000);
  return buf;
}
// Returns the matched time-step counter, or -1. Callers that record
// the counter can reject replay of the same code in its window.
static long long totpVerifyCounter(const std::string& base32Secret,
                                   const std::string& code,
                                   long long atSec) {
  std::string clean;
  for (char c : code) if (c >= '0' && c <= '9') clean += c;
  if (clean.size() != 6) return -1;
  std::string secret;
  if (!base32Decode(base32Secret, secret)) return -1;
  long long counter = atSec / 30;
  for (long long d = -1; d <= 1; d++)
    if (constantTimeEqual(totpCodeAt(secret, counter + d), clean))
      return counter + d;
  return -1;
}
static bool totpVerify(const std::string& base32Secret, const std::string& code,
                       long long atSec) {
  return totpVerifyCounter(base32Secret, code, atSec) >= 0;
}
