#pragma once
// OIDC helpers: base64url and RS256 id_token verification against a
// JWKS document, via OpenSSL EVP. Claim checks: issuer, audience,
// expiry, issued-at sanity and nonce.
#include <cstdint>
#include <cstring>
#include <string>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/bn.h>
#include "crypto.hpp"
#include "json.hpp"

static std::string b64UrlEncode(const std::string& in) {
  static const char* t =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  for (size_t i = 0; i < in.size(); i += 3) {
    size_t left = in.size() - i;
    unsigned a = static_cast<unsigned char>(in[i]);
    unsigned b = left > 1 ? static_cast<unsigned char>(in[i + 1]) : 0;
    unsigned c = left > 2 ? static_cast<unsigned char>(in[i + 2]) : 0;
    out += t[a >> 2];
    out += t[((a & 3) << 4) | (b >> 4)];
    if (left > 1) out += t[((b & 15) << 2) | (c >> 6)];
    if (left > 2) out += t[c & 63];
  }
  return out;
}
static bool b64UrlDecode(const std::string& in, std::string& out) {
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
  };
  out.clear();
  int buffer = 0, bits = 0;
  for (char c : in) {
    if (c == '=') break;
    int v = val(c);
    if (v < 0) return false;
    buffer = (buffer << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out += static_cast<char>((buffer >> bits) & 0xff);
    }
  }
  return true;
}

// Verifies an RS256 JWT. jwks is the parsed JWKS document. On success
// claims holds the payload. error is a short plain reason.
static bool verifyRs256Jwt(const std::string& token, const Json& jwks,
                           const std::string& issuer,
                           const std::string& clientId,
                           const std::string& nonce, long long nowSecValue,
                           Json& claims, std::string& error) {
  error = "Sign in failed. Try again.";
  size_t firstDot = token.find('.');
  size_t secondDot = firstDot == std::string::npos
      ? std::string::npos : token.find('.', firstDot + 1);
  if (firstDot == std::string::npos || secondDot == std::string::npos ||
      token.find('.', secondDot + 1) != std::string::npos)
    return false;
  std::string headerJson, payloadJson, signature;
  if (!b64UrlDecode(token.substr(0, firstDot), headerJson) ||
      !b64UrlDecode(token.substr(firstDot + 1, secondDot - firstDot - 1),
                    payloadJson) ||
      !b64UrlDecode(token.substr(secondDot + 1), signature))
    return false;
  Json header;
  JsonParser headerParser(headerJson);
  if (!headerParser.parse(header) || header.type != Json::Obj) return false;
  if (header.getStr("alg") != "RS256") return false;
  std::string kid = header.getStr("kid");
  JsonParser payloadParser(payloadJson);
  if (!payloadParser.parse(claims) || claims.type != Json::Obj) return false;

  const Json* keys = jwks.find("keys");
  if (!keys || keys->type != Json::Arr || keys->arr.empty()) return false;
  const Json* chosen = nullptr;
  for (auto& key : keys->arr) {
    if (key.type != Json::Obj) continue;
    if (!key.getStr("kty").empty() && key.getStr("kty") != "RSA") continue;
    std::string use = key.getStr("use");
    if (!use.empty() && use != "sig") continue;
    if (!kid.empty() && key.getStr("kid") == kid) { chosen = &key; break; }
    if (kid.empty() && !chosen) chosen = &key;
  }
  if (!chosen && kid.empty() && keys->arr.size() == 1 &&
      keys->arr[0].type == Json::Obj)
    chosen = &keys->arr[0];
  if (!chosen) {
    error = "Sign in failed. The provider key was not found.";
    return false;
  }
  std::string modulus, exponent;
  if (!b64UrlDecode(chosen->getStr("n"), modulus) || modulus.empty() ||
      !b64UrlDecode(chosen->getStr("e"), exponent) || exponent.empty())
    return false;
  BIGNUM* n = BN_bin2bn(
      reinterpret_cast<const unsigned char*>(modulus.data()),
      static_cast<int>(modulus.size()), nullptr);
  BIGNUM* e = BN_bin2bn(
      reinterpret_cast<const unsigned char*>(exponent.data()),
      static_cast<int>(exponent.size()), nullptr);
  EVP_PKEY* pkey = nullptr;
  if (n && e) {
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    if (bld) {
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n);
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e);
      OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
      EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
      if (pctx && params) {
        if (EVP_PKEY_fromdata_init(pctx) == 1)
          EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
      }
      if (pctx) EVP_PKEY_CTX_free(pctx);
      if (params) OSSL_PARAM_free(params);
      OSSL_PARAM_BLD_free(bld);
    }
  }
  if (n) BN_free(n);
  if (e) BN_free(e);
  if (!pkey) return false;
  std::string signingInput = token.substr(0, secondDot);
  EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();
  bool verified = false;
  if (mdCtx &&
      EVP_DigestVerifyInit(mdCtx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
      EVP_DigestVerifyUpdate(mdCtx, signingInput.data(),
                             signingInput.size()) == 1 &&
      EVP_DigestVerifyFinal(
          mdCtx, reinterpret_cast<const unsigned char*>(signature.data()),
          signature.size()) == 1)
    verified = true;
  if (mdCtx) EVP_MD_CTX_free(mdCtx);
  EVP_PKEY_free(pkey);
  if (!verified) {
    error = "Sign in failed. The provider token did not verify.";
    return false;
  }
  // Claims.
  if (claims.getStr("iss") != issuer) {
    error = "Sign in failed. Wrong provider.";
    return false;
  }
  bool audOk = false;
  const Json* aud = claims.find("aud");
  if (aud && aud->type == Json::Str) audOk = aud->str == clientId;
  if (aud && aud->type == Json::Arr)
    for (auto& item : aud->arr)
      if (item.type == Json::Str && item.str == clientId) audOk = true;
  std::string azp = claims.getStr("azp");
  if (!azp.empty() && azp != clientId) audOk = false;
  if (!audOk) {
    error = "Sign in failed. Wrong app.";
    return false;
  }
  long long exp = claims.getInt("exp");
  if (exp <= 0 || exp < nowSecValue - 60) {
    error = "Sign in failed. The provider token expired.";
    return false;
  }
  long long iat = claims.getInt("iat");
  if (iat > 0 && iat > nowSecValue + 300) {
    error = "Sign in failed. The provider token is not valid yet.";
    return false;
  }
  long long nbf = claims.getInt("nbf");
  if (nbf > 0 && nbf > nowSecValue + 60) {
    error = "Sign in failed. The provider token is not valid yet.";
    return false;
  }
  if (!nonce.empty() &&
      !constantTimeEqual(claims.getStr("nonce"), nonce)) {
    error = "Sign in failed. Try again.";
    return false;
  }
  if (claims.getStr("sub").empty()) return false;
  error.clear();
  return true;
}

// ---- Built-in provider signing helpers ----
// RSA key generation, PEM storage form, JWK export and RS256 signing.
// The private key PEM is encrypted by the caller before it is stored.
#include <openssl/bio.h>
#include <openssl/pem.h>

struct RsaSigningKey {
  std::string kid;
  std::string privateKeyPem;
  std::string modulus;   // raw bytes
  std::string exponent;  // raw bytes
};

static std::string bnToBytes(const BIGNUM* bn) {
  if (!bn) return "";
  int size = BN_num_bytes(bn);
  if (size <= 0) return "";
  std::string out(static_cast<size_t>(size), '\0');
  BN_bn2bin(bn, reinterpret_cast<unsigned char*>(&out[0]));
  return out;
}

static bool rsaKeyParts(EVP_PKEY* pkey, std::string& modulus,
                        std::string& exponent) {
  BIGNUM* n = nullptr;
  BIGNUM* e = nullptr;
  bool ok = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n) == 1 &&
            EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e) == 1;
  if (ok) {
    modulus = bnToBytes(n);
    exponent = bnToBytes(e);
    ok = !modulus.empty() && !exponent.empty();
  }
  if (n) BN_free(n);
  if (e) BN_free(e);
  return ok;
}

static std::string rsaKidFor(const std::string& modulus,
                             const std::string& exponent) {
  return toHex(sha256("hacko-rsa:" + modulus + ":" + exponent)).substr(0, 32);
}

static bool generateRsaSigningKey(RsaSigningKey& out) {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  EVP_PKEY* pkey = nullptr;
  bool ok = ctx && EVP_PKEY_keygen_init(ctx) == 1 &&
            EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) > 0 &&
            EVP_PKEY_keygen(ctx, &pkey) == 1 && pkey;
  if (ctx) EVP_PKEY_CTX_free(ctx);
  if (!ok) {
    if (pkey) EVP_PKEY_free(pkey);
    return false;
  }
  BIO* bio = BIO_new(BIO_s_mem());
  ok = bio && PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0,
                                       nullptr, nullptr) == 1;
  if (ok) {
    char* data = nullptr;
    long size = BIO_get_mem_data(bio, &data);
    if (size > 0 && data) out.privateKeyPem.assign(data, static_cast<size_t>(size));
    else ok = false;
  }
  if (bio) BIO_free(bio);
  if (ok) ok = rsaKeyParts(pkey, out.modulus, out.exponent);
  EVP_PKEY_free(pkey);
  if (!ok) return false;
  out.kid = rsaKidFor(out.modulus, out.exponent);
  return true;
}

// Loads a stored PEM and fills kid/modulus/exponent. The PEM itself is
// kept in out.privateKeyPem.
static bool loadRsaSigningKey(const std::string& pem, RsaSigningKey& out) {
  BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
  if (!bio) return false;
  EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!pkey) return false;
  bool ok = EVP_PKEY_base_id(pkey) == EVP_PKEY_RSA &&
            rsaKeyParts(pkey, out.modulus, out.exponent);
  EVP_PKEY_free(pkey);
  if (!ok) return false;
  out.privateKeyPem = pem;
  out.kid = rsaKidFor(out.modulus, out.exponent);
  return true;
}

static Json rsaJwkJson(const RsaSigningKey& key) {
  Json jwk = Json::object();
  jwk.set("kty", Json::string("RSA"));
  jwk.set("use", Json::string("sig"));
  jwk.set("alg", Json::string("RS256"));
  jwk.set("kid", Json::string(key.kid));
  jwk.set("n", Json::string(b64UrlEncode(key.modulus)));
  jwk.set("e", Json::string(b64UrlEncode(key.exponent)));
  return jwk;
}

static bool signRs256Jwt(const RsaSigningKey& key, const Json& claims,
                         std::string& token) {
  Json header = Json::object();
  header.set("alg", Json::string("RS256"));
  header.set("typ", Json::string("JWT"));
  header.set("kid", Json::string(key.kid));
  std::string signingInput = b64UrlEncode(jsonStringify(header)) + "." +
                             b64UrlEncode(jsonStringify(claims));
  BIO* bio = BIO_new_mem_buf(key.privateKeyPem.data(),
                             static_cast<int>(key.privateKeyPem.size()));
  if (!bio) return false;
  EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!pkey) return false;
  EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();
  size_t sigSize = 0;
  bool ok = mdCtx &&
      EVP_DigestSignInit(mdCtx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
      EVP_DigestSignUpdate(mdCtx, signingInput.data(),
                           signingInput.size()) == 1 &&
      EVP_DigestSignFinal(mdCtx, nullptr, &sigSize) == 1 && sigSize > 0;
  std::string signature;
  if (ok) {
    signature.assign(sigSize, '\0');
    ok = EVP_DigestSignFinal(
             mdCtx, reinterpret_cast<unsigned char*>(&signature[0]),
             &sigSize) == 1;
    signature.resize(sigSize);
  }
  if (mdCtx) EVP_MD_CTX_free(mdCtx);
  EVP_PKEY_free(pkey);
  if (!ok) return false;
  token = signingInput + "." + b64UrlEncode(signature);
  return true;
}
