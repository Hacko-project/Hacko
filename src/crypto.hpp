#pragma once
// Crypto helpers: hex, random bytes, SHA-256, HMAC, PBKDF2. No external libraries.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <unistd.h>
#include <openssl/evp.h>

static const int PBKDF2_ITERATIONS = 600000;

static std::string toHex(const unsigned char* data, size_t len) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; i++) {
    out += digits[data[i] >> 4];
    out += digits[data[i] & 15];
  }
  return out;
}
static std::string toHex(const std::string& s) {
  return toHex(reinterpret_cast<const unsigned char*>(s.data()), s.size());
}
static bool fromHex(const std::string& hex, std::string& out) {
  if (hex.size() % 2) return false;
  out.clear();
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < hex.size(); i += 2) {
    int a = val(hex[i]), b = val(hex[i + 1]);
    if (a < 0 || b < 0) return false;
    out += static_cast<char>((a << 4) | b);
  }
  return true;
}
static std::string randomBytes(size_t n) {
  std::string out(n, '\0');
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) { std::perror("open /dev/urandom"); std::exit(1); }
  size_t got = 0;
  while (got < n) {
    ssize_t r = read(fd, &out[got], n - got);
    if (r <= 0) { std::perror("read /dev/urandom"); std::exit(1); }
    got += static_cast<size_t>(r);
  }
  close(fd);
  return out;
}
static std::string randomHex(size_t bytes) { return toHex(randomBytes(bytes)); }
static bool constantTimeEqual(const std::string& a, const std::string& b) {
  size_t n = std::max(a.size(), b.size());
  unsigned diff = static_cast<unsigned>(a.size() ^ b.size());
  for (size_t i = 0; i < n; i++) {
    unsigned char ca = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
    unsigned char cb = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
    diff |= static_cast<unsigned>(ca ^ cb);
  }
  return diff == 0;
}

// SHA-256, written from the spec.
class Sha256 {
 public:
  Sha256() { reset(); }
  void reset() {
    h_[0]=0x6a09e667; h_[1]=0xbb67ae85; h_[2]=0x3c6ef372; h_[3]=0xa54ff53a;
    h_[4]=0x510e527f; h_[5]=0x9b05688c; h_[6]=0x1f83d9ab; h_[7]=0x5be0cd19;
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
    for (int i = 0; i < 8; i++) lenBuf[i] = static_cast<unsigned char>(bits >> (56 - i * 8));
    updatePad(lenBuf, 8);
    std::string out(32, '\0');
    for (int i = 0; i < 8; i++) {
      out[i*4]   = static_cast<char>(h_[i] >> 24);
      out[i*4+1] = static_cast<char>(h_[i] >> 16);
      out[i*4+2] = static_cast<char>(h_[i] >> 8);
      out[i*4+3] = static_cast<char>(h_[i]);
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
  static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
  void transform(const unsigned char* block) {
    static const uint32_t K[64] = {
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
      w[i] = (uint32_t(block[i*4]) << 24) | (uint32_t(block[i*4+1]) << 16) |
             (uint32_t(block[i*4+2]) << 8) | uint32_t(block[i*4+3]);
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
      uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h_[0],b=h_[1],c=h_[2],d=h_[3],e=h_[4],f=h_[5],g=h_[6],hh=h_[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
      uint32_t ch = (e & f) ^ (~e & g);
      uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h_[0]+=a; h_[1]+=b; h_[2]+=c; h_[3]+=d; h_[4]+=e; h_[5]+=f; h_[6]+=g; h_[7]+=hh;
  }
  uint32_t h_[8];
  unsigned char buf_[64];
  size_t bufLen_;
  uint64_t totalLen_;
};
static std::string sha256(const std::string& s) { Sha256 h; h.update(s); return h.finish(); }
static std::string hmacSha256(const std::string& key, const std::string& msg) {
  std::string k = key.size() > 64 ? sha256(key) : key;
  k.resize(64, '\0');
  std::string inner, outer;
  for (int i = 0; i < 64; i++) {
    inner += static_cast<char>(static_cast<unsigned char>(k[i]) ^ 0x36);
    outer += static_cast<char>(static_cast<unsigned char>(k[i]) ^ 0x5c);
  }
  Sha256 h1; h1.update(inner); h1.update(msg);
  Sha256 h2; h2.update(outer); h2.update(h1.finish());
  return h2.finish();
}
static std::string pbkdf2Sha256(const std::string& password, const std::string& salt,
                                int iterations, size_t dkLen) {
  // OpenSSL PBKDF2, same standard output as the hand rolled
  // loop below, about ten times faster with hardware SHA.
  // The hand rolled version made every signup and login take
  // over a second of CPU, which capped the whole server.
  std::string fast(dkLen, '\0');
  if (PKCS5_PBKDF2_HMAC(password.data(),
          static_cast<int>(password.size()),
          reinterpret_cast<const unsigned char*>(salt.data()),
          static_cast<int>(salt.size()), iterations, EVP_sha256(),
          static_cast<int>(dkLen),
          reinterpret_cast<unsigned char*>(&fast[0])) == 1)
    return fast;
  std::string out;
  uint32_t block = 1;
  while (out.size() < dkLen) {
    std::string first = salt;
    first += static_cast<char>(block >> 24); first += static_cast<char>(block >> 16);
    first += static_cast<char>(block >> 8);  first += static_cast<char>(block);
    std::string u = hmacSha256(password, first);
    std::string t = u;
    for (int i = 1; i < iterations; i++) {
      u = hmacSha256(password, u);
      for (size_t j = 0; j < t.size(); j++) t[j] = static_cast<char>(t[j] ^ u[j]);
    }
    out += t;
    block++;
  }
  out.resize(dkLen);
  return out;
}

