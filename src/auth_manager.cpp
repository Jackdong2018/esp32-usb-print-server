#include "auth_manager.h"
#include "config.h"

#include <Arduino.h>
#include <Preferences.h>
#include "esp_random.h"
#include "mbedtls/sha256.h"

namespace {
constexpr const char *NVS_NS  = "printsrv-auth";
constexpr const char *K_SALT  = "salt";
constexpr const char *K_HASH  = "hash";

struct Session {
  char     token[65];
  uint32_t until;
};

Session  g_sess[ADMIN_SESSION_MAX];
char     g_salt[33] = "";
char     g_hash[65] = "";
uint32_t g_lockUntil = 0;
uint32_t g_failCount = 0;
bool     g_configured = false;

void toHex(const uint8_t *in, size_t len, char *out) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < len; ++i) {
    out[i * 2]     = hex[in[i] >> 4];
    out[i * 2 + 1] = hex[in[i] & 0x0F];
  }
  out[len * 2] = '\0';
}

int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool fromHex(const char *s, size_t bytes, uint8_t *out) {
  if (!s) return false;
  for (size_t i = 0; i < bytes; ++i) {
    const int hi = hexVal(s[i * 2]), lo = hexVal(s[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return true;
}

void deriveHash(const char *saltHex, const char *pass, char out[65]) {
  uint8_t salt[16] = {0};
  fromHex(saltHex, sizeof(salt), salt);
  uint8_t buf[16 + 128];
  const size_t sl = sizeof(salt);
  memcpy(buf, salt, sl);
  const size_t pl = strnlen(pass ? pass : "", sizeof(buf) - sl);
  memcpy(buf + sl, pass ? pass : "", pl);
  uint8_t digest[32];
  mbedtls_sha256(buf, sl + pl, digest, 0);
  toHex(digest, sizeof(digest), out);
}

bool constantEq(const char *a, const char *b) {
  if (!a || !b) return false;
  const size_t la = strlen(a), lb = strlen(b);
  if (la != lb) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < la; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

void newRandomHex(uint8_t *bytes, size_t n, char *hexOut) {
  esp_fill_random(bytes, n);
  toHex(bytes, n, hexOut);
}
}  // namespace

bool authBegin() {
  Preferences p;
  if (!p.begin(NVS_NS, true)) return false;
  if (p.isKey(K_SALT) && p.isKey(K_HASH)) {
    p.getString(K_SALT, g_salt, sizeof(g_salt));
    p.getString(K_HASH, g_hash, sizeof(g_hash));
    g_configured = (g_salt[0] && g_hash[0]);
  }
  p.end();
  FWLOGI("[auth] 管理鉴权：%s\n", g_configured ? "已启用（需要登录）" : "未设置密码（首次配网向导）");
  return g_configured;
}

bool authConfigured() { return g_configured; }

bool authSetPassword(const char *pass) {
  if (!pass || strlen(pass) < ADMIN_PASS_MIN_LEN || strlen(pass) > 63) return false;
  uint8_t raw[16];
  char salt[33], hash[65];
  newRandomHex(raw, sizeof(raw), salt);
  deriveHash(salt, pass, hash);

  Preferences p;
  if (!p.begin(NVS_NS, false)) return false;
  p.putString(K_SALT, salt);
  p.putString(K_HASH, hash);
  p.end();
  strlcpy(g_salt, salt, sizeof(g_salt));
  strlcpy(g_hash, hash, sizeof(g_hash));
  g_configured = true;
  g_failCount = 0;
  g_lockUntil = 0;
  memset(g_sess, 0, sizeof(g_sess));
  FWLOGI_LN("[auth] 管理员密码已更新");
  return true;
}

bool authCheckPassword(const char *pass) {
  if (!g_configured || !pass) return false;
  char h[65];
  deriveHash(g_salt, pass, h);
  return constantEq(h, g_hash);
}

int authFailuresLeft() {
  if (!g_lockUntil) return 0;
  if ((int32_t)(millis() - g_lockUntil) >= 0) {
    g_lockUntil = 0;
    g_failCount = 0;
    return 0;
  }
  return (int)((g_lockUntil - millis()) / 1000);
}

bool authLogin(const char *pass, char *tokenOut, size_t cap) {
  if (!g_configured || !tokenOut || cap < 33) return false;
  const int left = authFailuresLeft();
  if (left > 0) {
    FWLOGE("[auth] 登录临时锁定，剩余 %d s\n", left);
    return false;
  }
  if (!authCheckPassword(pass)) {
    if (++g_failCount >= ADMIN_FAIL_LOCK_COUNT) {
      g_lockUntil = millis() + ADMIN_FAIL_LOCK_MS;
      g_failCount = 0;
      FWLOGE("[auth] 连续失败 %d 次，锁定 %lu ms\n",
                    ADMIN_FAIL_LOCK_COUNT, (unsigned long)ADMIN_FAIL_LOCK_MS);
    }
    return false;
  }
  g_failCount = 0;
  g_lockUntil = 0;

  const uint32_t now = millis();
  int slot = -1;
  for (int i = 0; i < ADMIN_SESSION_MAX; ++i) {
    if (!g_sess[i].token[0] || (int32_t)(now - g_sess[i].until) >= 0) {
      slot = i;
      break;
    }
  }
  if (slot < 0) slot = 0;   // 全满时顶掉最早的一个
  uint8_t raw[16];
  newRandomHex(raw, sizeof(raw), g_sess[slot].token);
  g_sess[slot].until = now + ADMIN_SESSION_TTL_MS;
  strlcpy(tokenOut, g_sess[slot].token, cap);
  return true;
}

bool authVerifyToken(const char *token) {
  if (!g_configured || !token || !token[0]) return false;
  const uint32_t now = millis();
  for (int i = 0; i < ADMIN_SESSION_MAX; ++i) {
    if (g_sess[i].token[0] && (int32_t)(now - g_sess[i].until) < 0 &&
        constantEq(g_sess[i].token, token)) {
      return true;
    }
  }
  return false;
}

void authLogout(const char *token) {
  if (!token) return;
  for (int i = 0; i < ADMIN_SESSION_MAX; ++i) {
    if (constantEq(g_sess[i].token, token)) g_sess[i].token[0] = '\0';
  }
}

void authFactoryReset() {
  Preferences p;
  if (p.begin(NVS_NS, false)) { p.clear(); p.end(); }
  memset(g_sess, 0, sizeof(g_sess));
  g_salt[0] = '\0';
  g_hash[0] = '\0';
  g_configured = false;
  g_failCount = 0;
  g_lockUntil = 0;
}
