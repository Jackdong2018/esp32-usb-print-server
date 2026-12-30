#include "captive_portal.h"
#include "config.h"
#include "auth_manager.h"
#include "wifi_manager.h"

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <string.h>

// 只在 monitorTask 中调用，单任务单点访问，无跨任务并发。
namespace {
WiFiUDP s_dns;
bool    s_bound = false;
uint32_t s_replies = 0;

// 解析 DNS 问题区，返回问题区结束偏移（0 = 报文非法）。
// 只处理标准 UDP 53 单问题 A 查询，不做递归、不转发。
size_t parseQuestion(const uint8_t *p, size_t n, uint16_t &qtype, uint16_t &qclass,
                     uint16_t &qdcount) {
  qdcount = 0;
  if (n < 12) return 0;
  if (p[2] & 0x80) return 0;                       // 这是应答，不是查询
  qdcount = (uint16_t)((p[4] << 8) | p[5]);
  if (qdcount == 0) return 0;

  size_t pos = 12;
  bool jumped = false;
  size_t endAfterName = 0;
  while (pos < n) {
    const uint8_t len = p[pos];
    if (len & 0xC0) {                              // 压缩指针（正常首查询不该有，容错）
      if (pos + 2 > n) return 0;
      if (!jumped) endAfterName = pos + 2;
      jumped = true;
      break;
    }
    if (len == 0) { endAfterName = pos + 1; break; }
    pos += 1 + len;
    if (pos > n) return 0;
  }
  if (!endAfterName || endAfterName + 4 > n || endAfterName + 4 > 470) return 0;
  qtype  = (uint16_t)((p[endAfterName] << 8) | p[endAfterName + 1]);
  qclass = (uint16_t)((p[endAfterName + 2] << 8) | p[endAfterName + 3]);
  return endAfterName + 4;
}

void answerQuery(const uint8_t *req, size_t n, size_t qend, uint16_t qid,
                 uint16_t qtype, uint16_t qclass) {
  uint8_t resp[512];
  const IPAddress ap = WiFi.softAPIP();
  // 头部：QR=1, RD=1, RA=1；QDCOUNT=1；A 查询给 1 条应答，其它类型给 0 条
  const bool isA = (qtype == 1 && qclass == 1);
  resp[0] = (uint8_t)(qid >> 8);
  resp[1] = (uint8_t)(qid & 0xFF);
  resp[2] = 0x81;
  resp[3] = 0x80;
  resp[4] = 0; resp[5] = 1;
  resp[6] = 0; resp[7] = isA ? 1 : 0;
  resp[8] = 0; resp[9] = 0;
  resp[10] = 0; resp[11] = 0;
  memcpy(resp + 12, req + 12, qend - 12);
  size_t o = qend;
  if (isA) {
    // 压缩指针 0xC00C 指向问题区的域名，TTL=0 避免手机缓存配网地址
    resp[o++] = 0xC0; resp[o++] = 0x0C;
    resp[o++] = 0;    resp[o++] = 1;     // TYPE A
    resp[o++] = 0;    resp[o++] = 1;     // CLASS IN
    resp[o++] = 0;    resp[o++] = 0;    resp[o++] = 0; resp[o++] = 0;  // TTL 0
    resp[o++] = 0;    resp[o++] = 4;     // RDLENGTH
    resp[o++] = ap[0]; resp[o++] = ap[1]; resp[o++] = ap[2]; resp[o++] = ap[3];
  }
  const IPAddress peer = s_dns.remoteIP();
  const uint16_t  port = s_dns.remotePort();
  if (s_dns.beginPacket(peer, port)) {
    s_dns.write(resp, o);
    s_dns.endPacket();
    if (++s_replies <= 3 || s_replies % 25 == 0) {
      FWLOGI("[captive] DNS 应答 #%lu -> %s (%s)\n", (unsigned long)s_replies,
             ap.toString().c_str(), peer.toString().c_str());
    }
  }
}
}  // namespace

void captivePortalBegin() {
  s_bound = false;
  s_replies = 0;
}

void captivePortalService() {
  const WifiStatus w = wifiManagerStatus();
  // 只有「未设管理员密码 + AP 开着 + STA 未连上」才劫持 DNS：
  //   · STA 一连通立即停掉，避免影响设备/手机正常 DNS；
  //   · 已有管理密码时也不启用，防止 STA 掉线重开 AP 干扰局域网。
  const bool want = !authConfigured() && w.apOn && !w.staConnected;
  if (!want) {
    if (s_bound) {
      s_dns.stop();
      s_bound = false;
      FWLOGI_LN("[captive] 配网完成，已关闭强制门户 DNS");
    }
    return;
  }
  if (!s_bound) {
    if (s_dns.begin(53)) {
      s_dns.setTimeout(0);              // 非阻塞：绝不拖慢 monitorTask 喂狗
      s_bound = true;
      s_replies = 0;
      FWLOGI("[captive] 已启用配网强制门户 DNS -> %s\n", w.apIp);
    }
    return;
  }

  // 每轮最多处理 4 个查询，防止空口拥塞时占满 200ms 监控周期
  uint8_t buf[512];
  for (int i = 0; i < 4; ++i) {
    const int n = s_dns.parsePacket();
    if (n <= 0) break;
    if (n > (int)sizeof(buf)) {
      while (s_dns.available() > 0) s_dns.read();   // 丢弃超长包
      continue;
    }
    const int got = s_dns.read(buf, n);
    if (got != n) continue;
    uint16_t qtype = 0, qclass = 0, qdcount = 0;
    bool compressed = false;
    const size_t qend = parseQuestion(buf, (size_t)n, qtype, qclass, qdcount);
    if (!qend) continue;
    const uint16_t qid = (uint16_t)((buf[0] << 8) | buf[1]);
    answerQuery(buf, (size_t)n, qend, qid, qtype, qclass);
    if (qdcount > 1) break;              // 非常规多问题包，只答第一个
  }
}
