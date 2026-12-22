#pragma once
// Field encryption at rest: AES-256-GCM via OpenSSL EVP.
// Stored form is base64(nonce(12) || tag(16) || ciphertext).
// Envelope keys: the master key (HACKO_ENCRYPTION_KEY or the key file)
// only wraps a random data key. The data key encrypts the fields and is
// stored wrapped in the meta table with a key version, so the master
// key can be rotated without re-encrypting the database.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
#include "crypto.hpp"

static std::string g_masterKey;  // 32 raw bytes, from env or key file
static std::string g_encKey;     // 32 raw bytes, the data key
static long long g_keyVersion = 1;
static std::string g_wrappedDataKey;  // encryptFieldWith(master, data key)
static std::string g_keySource;       // "env" or "file"
static std::string g_keyFilePath;

static std::string b64Encode(const std::string& in) {
  static const char* t =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  for (size_t i = 0; i < in.size(); i += 3) {
    size_t left = in.size() - i;
    unsigned a = static_cast<unsigned char>(in[i]);
    unsigned b = left > 1 ? static_cast<unsigned char>(in[i + 1]) : 0;
    unsigned c = left > 2 ? static_cast<unsigned char>(in[i + 2]) : 0;
    out += t[a >> 2];
    out += t[((a & 3) << 4) | (b >> 4)];
    out += left > 1 ? t[((b & 15) << 2) | (c >> 6)] : '=';
    out += left > 2 ? t[c & 63] : '=';
  }
  return out;
}
static bool b64DecodeRaw(const std::string& in, std::string& out) {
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
  }
  return true;
}

static bool parseEncKey(const std::string& rawIn, std::string& key) {
  std::string raw = rawIn;
  while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r' ||
                          raw.back() == ' ' || raw.back() == '\t'))
    raw.pop_back();
  size_t start = raw.find_first_not_of(" \t\r\n");
  if (start == std::string::npos) return false;
  raw = raw.substr(start);
  if (raw.size() == 64) {
    if (!fromHex(raw, key) || key.size() != 32) return false;
  } else {
    if (!b64DecodeRaw(raw, key) || key.size() != 32) return false;
  }
  // Refuse obviously weak keys: all same byte, or almost no variety.
  bool seen[256] = {false};
  int distinct = 0;
  for (unsigned char c : key)
    if (!seen[c]) { seen[c] = true; distinct++; }
  return distinct >= 8;
}

// Loads the master key from HACKO_ENCRYPTION_KEY, else <dbPath>.key,
// else generates that file (0600) and warns. The data key is unwrapped
// or created by loadDb. Returns false to refuse start.
static bool initEncryptionKey(const std::string& dbPath) {
  g_keyFilePath = dbPath + ".key";
  if (const char* env = std::getenv("HACKO_ENCRYPTION_KEY")) {
    g_keySource = "env";
    if (!parseEncKey(env, g_masterKey)) {
      std::cerr << "[hacko] HACKO_ENCRYPTION_KEY is not valid. Use 64 hex "
                   "characters or base64 for 32 random bytes.\n";
      return false;
    }
    return true;
  }
  g_keySource = "file";
  std::string keyPath = g_keyFilePath;
  std::ifstream in(keyPath, std::ios::binary);
  if (in) {
    std::string content((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
    if (!parseEncKey(content, g_masterKey)) {
      std::cerr << "[hacko] key file is not valid: " << keyPath << "\n";
      return false;
    }
    chmod(keyPath.c_str(), 0600);
    return true;
  }
  g_masterKey = randomBytes(32);
  int fd = open(keyPath.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) {
    std::cerr << "[hacko] could not create key file: " << keyPath << "\n";
    return false;
  }
  std::string hex = toHex(g_masterKey) + "\n";
  ssize_t w = write(fd, hex.data(), hex.size());
  close(fd);
  if (w != static_cast<ssize_t>(hex.size())) {
    std::cerr << "[hacko] could not write key file: " << keyPath << "\n";
    return false;
  }
  chmod(keyPath.c_str(), 0600);
  std::cerr << "[hacko] warning: generated encryption key file " << keyPath
            << ". Back it up. Without it the database cannot be read.\n";
  return true;
}

static std::string encryptFieldWith(const std::string& key,
                                    const std::string& plain) {
  std::string nonce = randomBytes(12);
  std::string cipher(plain.size(), '\0');
  unsigned char tag[16];
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  bool ok = ctx &&
      EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
      EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                         reinterpret_cast<const unsigned char*>(key.data()),
                         reinterpret_cast<const unsigned char*>(nonce.data())) == 1;
  if (ok && !plain.empty())
    ok = EVP_EncryptUpdate(
             ctx, reinterpret_cast<unsigned char*>(&cipher[0]), &len,
             reinterpret_cast<const unsigned char*>(plain.data()),
             static_cast<int>(plain.size())) == 1;
  if (ok)
    ok = EVP_EncryptFinal_ex(
             ctx,
             reinterpret_cast<unsigned char*>(&cipher[0]) + plain.size(),
             &len) == 1 &&
         EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
  if (ctx) EVP_CIPHER_CTX_free(ctx);
  if (!ok) { std::cerr << "[hacko] encryption failed\n"; std::exit(1); }
  std::string packed = nonce + std::string(reinterpret_cast<char*>(tag), 16) + cipher;
  return b64Encode(packed);
}
// Empty stored value decrypts to empty (legacy rows). Returns false on a
// bad tag, which is how a wrong key is detected.
static bool decryptFieldWith(const std::string& key,
                             const std::string& stored, std::string& plain) {
  plain.clear();
  if (stored.empty()) return true;
  std::string packed;
  if (!b64DecodeRaw(stored, packed) || packed.size() < 28) return false;
  std::string nonce = packed.substr(0, 12);
  std::string tag = packed.substr(12, 16);
  std::string cipher = packed.substr(28);
  plain.assign(cipher.size(), '\0');
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  bool ok = ctx &&
      EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
      EVP_DecryptInit_ex(ctx, nullptr, nullptr,
                         reinterpret_cast<const unsigned char*>(key.data()),
                         reinterpret_cast<const unsigned char*>(nonce.data())) == 1;
  if (ok && !cipher.empty())
    ok = EVP_DecryptUpdate(
             ctx, reinterpret_cast<unsigned char*>(&plain[0]), &len,
             reinterpret_cast<const unsigned char*>(cipher.data()),
             static_cast<int>(cipher.size())) == 1;
  if (ok)
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                             const_cast<char*>(tag.data())) == 1 &&
         EVP_DecryptFinal_ex(
             ctx,
             reinterpret_cast<unsigned char*>(&plain[0]) + cipher.size(),
             &len) == 1;
  if (ctx) EVP_CIPHER_CTX_free(ctx);
  if (!ok) plain.clear();
  return ok;
}
static std::string usernameIndex(const std::string& lowerUsername) {
  return toHex(hmacSha256(g_encKey, "username:" + lowerUsername));
}

static std::string encryptField(const std::string& plain) {
  return encryptFieldWith(g_encKey, plain);
}
static bool decryptField(const std::string& stored, std::string& plain) {
  return decryptFieldWith(g_encKey, stored, plain);
}
// Rewrites the key file after a rotation. Only used when the master key
// came from the file. Writes a temp file then renames over the old one.
static bool writeMasterKeyFile(const std::string& key) {
  if (g_keyFilePath.empty()) return false;
  std::string tmpPath = g_keyFilePath + ".tmp";
  int fd = open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) return false;
  std::string hex = toHex(key) + "\n";
  ssize_t w = write(fd, hex.data(), hex.size());
  bool ok = w == static_cast<ssize_t>(hex.size()) && fsync(fd) == 0;
  close(fd);
  if (!ok || rename(tmpPath.c_str(), g_keyFilePath.c_str()) != 0) {
    unlink(tmpPath.c_str());
    return false;
  }
  chmod(g_keyFilePath.c_str(), 0600);
  return true;
}
