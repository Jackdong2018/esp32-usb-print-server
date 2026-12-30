#include "net_cfg.h"
#include "config.h"

#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

namespace {
constexpr const char *NVS_NS     = "printsrv-net";
constexpr const char *K_HOST     = "hostname";
constexpr const char *K_STATIC   = "static_on";
constexpr const char *K_IP       = "static_ip";
constexpr const char *K_MASK     = "static_mask";
constexpr const char *K_GW       = "static_gw";
constexpr const char *K_DNS      = "static_dns";
constexpr const char *K_LED      = "led_mode";

char g_host[32] = FW_HOSTNAME;
char g_ip[16]   = "";
char g_mask[16] = "255.255.255.0";
char g_gw[16]   = "";
char g_dns[16]  = "";
bool g_static   = false;
int  g_ledMode  = STATUS_LED_DEFAULT_MODE;

// 只接受点分十进制 IPv4，且每段 <= 255；拒绝空串/前导多余字符
bool parseIp4(const char *s, uint8_t out[4]) {
  if (!s || !*s) return false;
  int n = 0;
  const char *p = s;
  for (;;) {
    if (!isdigit((unsigned char)*p)) return false;
    int v = 0, digits = 0;
    while (isdigit((unsigned char)*p)) {
      v = v * 10 + (*p - '0');
      if (v > 255) return false;
      ++digits;
      ++p;
    }
    if (!digits) return false;
    out[n++] = (uint8_t)v;
    if (!*p) break;
    if (*p != '.' || n >= 4) return false;
    ++p;
  }
  return n == 4;
}

bool validIp4(const char *s) {
  uint8_t a[4];
  return parseIp4(s, a);
}

// 主机名只允许字母/数字/连字符，禁止点（.local 由 mDNS 层拼），长度 1..31
void sanitizeHost(const char *s, char out[32]) {
  size_t k = 0;
  if (s) {
    for (; *s && k < 31; ++s) {
      const unsigned char c = (unsigned char)*s;
      if (isalnum(c)) out[k++] = (char)tolower(c);
      else if (c == '-' || c == '_') out[k++] = '-';
    }
  }
  while (k > 0 && out[k - 1] == '-') --k;
  out[k] = '\0';
  if (!k) strlcpy(out, FW_HOSTNAME, 32);
}
}  // namespace

void netCfgBegin() {
  Preferences p;
  if (!p.begin(NVS_NS, true)) return;
  if (p.isKey(K_HOST)) {
    char tmp[64] = "";
    p.getString(K_HOST, tmp, sizeof(tmp));
    sanitizeHost(tmp, g_host);
  }
  g_static = p.getBool(K_STATIC, false);
  if (p.isKey(K_IP))   p.getString(K_IP, g_ip, sizeof(g_ip));
  if (p.isKey(K_MASK)) p.getString(K_MASK, g_mask, sizeof(g_mask));
  if (p.isKey(K_GW))   p.getString(K_GW, g_gw, sizeof(g_gw));
  if (p.isKey(K_DNS))  p.getString(K_DNS, g_dns, sizeof(g_dns));
  if (p.isKey(K_LED))  g_ledMode = p.getInt(K_LED, STATUS_LED_DEFAULT_MODE);
  p.end();
  if (g_ledMode < 0 || g_ledMode > 2) g_ledMode = STATUS_LED_DEFAULT_MODE;
  if (!validIp4(g_mask)) strlcpy(g_mask, "255.255.255.0", sizeof(g_mask));
  if (g_static && !validIp4(g_ip)) {
    FWLOGE_LN("[netcfg] 保存的静态 IP 非法，回退 DHCP");
    g_static = false;
  }
  FWLOGI("[netcfg] hostname=%s.local static=%s(%s) led_mode=%d\n",
                g_host, g_static ? "on" : "off", g_ip, g_ledMode);
}

const char *netCfgHostname() { return g_host; }

bool netCfgSetHostname(const char *host) {
  char clean[32];
  sanitizeHost(host, clean);
  if (!strcmp(clean, g_host)) return true;
  strlcpy(g_host, clean, sizeof(g_host));
  WiFi.setHostname(g_host);
  Preferences p;
  if (p.begin(NVS_NS, false)) {
    p.putString(K_HOST, g_host);
    p.end();
  }
  FWLOGI("[netcfg] 主机名 -> %s.local\n", g_host);
  return true;
}

bool netCfgStaticEnabled() { return g_static; }

void netCfgStaticGet(char ip[16], char mask[16], char gw[16], char dns[16]) {
  if (ip)   strlcpy(ip, g_ip, 16);
  if (mask) strlcpy(mask, g_mask, 16);
  if (gw)   strlcpy(gw, g_gw, 16);
  if (dns)  strlcpy(dns, g_dns, 16);
}

bool netCfgSetStatic(bool on, const char *ip, const char *mask,
                     const char *gw, const char *dns) {
  char cip[16] = "", cmask[16] = "255.255.255.0", cgw[16] = "", cdns[16] = "";
  if (ip && *ip) strlcpy(cip, ip, sizeof(cip));
  if (mask && *mask) strlcpy(cmask, mask, sizeof(cmask));
  if (gw && *gw) strlcpy(cgw, gw, sizeof(cgw));
  if (dns && *dns) strlcpy(cdns, dns, sizeof(cdns));

  if (on) {
    if (!validIp4(cip) || !validIp4(cmask)) return false;
    if (*cgw && !validIp4(cgw)) return false;
    if (*cdns && !validIp4(cdns)) return false;
  } else {
    cip[0] = '\0';
  }

  Preferences p;
  if (!p.begin(NVS_NS, false)) return false;
  p.putBool(K_STATIC, on);
  p.putString(K_IP, cip);
  p.putString(K_MASK, cmask);
  p.putString(K_GW, cgw);
  p.putString(K_DNS, cdns);
  p.end();

  g_static = on;
  strlcpy(g_ip, cip, sizeof(g_ip));
  strlcpy(g_mask, cmask, sizeof(g_mask));
  strlcpy(g_gw, cgw, sizeof(g_gw));
  strlcpy(g_dns, cdns, sizeof(g_dns));
  // 立即在当前连接上生效（若刚从 DHCP 切静态，短暂无网络属预期）
  netCfgApplyWifi();
  FWLOGI("[netcfg] 静态 IP %s -> %s mask=%s gw=%s dns=%s\n",
                on ? "开启" : "关闭", g_ip, g_mask, g_gw, g_dns);
  return true;
}

void netCfgApplyWifi() {
  if (!g_static || !validIp4(g_ip)) return;
  uint8_t a[4], m[4], gw[4], dn[4];
  parseIp4(g_ip, a);
  parseIp4(g_mask, m);
  if (!parseIp4(g_gw, gw)) memset(gw, 0, sizeof(gw));
  if (!parseIp4(g_dns, dn)) memset(dn, 0, sizeof(dn));
  const IPAddress local(a[0], a[1], a[2], a[3]);
  const IPAddress mask(m[0], m[1], m[2], m[3]);
  const IPAddress gateway(gw[0], gw[1], gw[2], gw[3]);
  const IPAddress dns(dn[0], dn[1], dn[2], dn[3]);
  if (!WiFi.config(local, gateway, mask, dns)) {
    FWLOGE_LN("[netcfg] WiFi.config 静态地址失败");
  }
}

int  netCfgLedMode()       { return g_ledMode; }
void netCfgSetLedMode(int mode) {
  if (mode < 0 || mode > 2) return;
  g_ledMode = mode;
  Preferences p;
  if (p.begin(NVS_NS, false)) {
    p.putInt(K_LED, mode);
    p.end();
  }
  if (mode == 0 && STATUS_LED_PIN >= 0) digitalWrite(STATUS_LED_PIN, LOW);
  FWLOGI("[netcfg] LED 模式 -> %d\n", mode);
}

void netCfgFactoryReset() {
  Preferences p;
  if (p.begin(NVS_NS, false)) { p.clear(); p.end(); }
  strlcpy(g_host, FW_HOSTNAME, sizeof(g_host));
  g_static = false;
  g_ip[0] = '\0';
  strlcpy(g_mask, "255.255.255.0", sizeof(g_mask));
  g_gw[0] = '\0';
  g_dns[0] = '\0';
  g_ledMode = STATUS_LED_DEFAULT_MODE;
  WiFi.setHostname(g_host);
}
