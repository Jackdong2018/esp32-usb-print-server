#include "wsd_discovery.h"
#include "config.h"
#include "sysmon.h"
#include "printer_identity.h"
#include "wifi_manager.h"
#include "mdns_responder.h"

#include <Arduino.h>
#include <WiFi.h>
#include <errno.h>
#include <lwip/sockets.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

// ============================================================================
// WS-Discovery 1.0/2005 + DPWS + Microsoft PnP-X（打印机类别）
//
// Windows 的「添加打印机 → 自动搜索」走 WS-Discovery（UDP 3702）而不是 mDNS：
//   1) Probe → 单播 ProbeMatches（wsdp:Device + nprt:PrintDeviceType，XAddrs 指向本机 80）
//   2) Resolve → 单播 ResolveMatches
//   3) 上线 Hello / 每 60s 重发 Hello，确保已打开的网络发现列表持续可见
//   4) HTTP POST 到 XAddrs → DPWS GetResponse（ThisDevice / ThisModel / Relationship，
//      含 pnpx:DeviceCategory=Printers 与 HardwareId/CompatibleId）
//   5) WS-Print GetPrinterElements → 最小 PrinterDescription
// 本模块只负责「被发现与身份描述」，打印数据仍走 RAW 9100 + 原厂驱动。
// ============================================================================
namespace {

constexpr const char *kWsdGroup = "239.255.255.250";
constexpr uint16_t    kWsdPort  = 3702;
constexpr uint32_t    kHelloMs  = 60000UL;
constexpr size_t      kPktMax   = 2000;

int    s_sock = -1;
char   s_uuid[40] = "";         // 纯 UUID，与 mDNS 共用设备身份
uint32_t s_msgNum = 1;
uint32_t s_metaVer = 1;
char   s_lastName[40] = "";

uint32_t localIpv4() {
  IPAddress ip = WiFi.localIP();
  if (ip[0] == 0 && ip[1] == 0) ip = WiFi.softAPIP();
  return ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
         ((uint32_t)ip[2] << 8) | (uint32_t)ip[3];
}

void xmlEscape(const char *s, String &out) {
  if (!s) return;
  for (; *s; ++s) {
    switch (*s) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      default:  out += *s;
    }
  }
}

void xmlEscape(const String &s, String &out) { xmlEscape(s.c_str(), out); }

// 提取「<任意前缀:tag>内容</...>」；UDP 包已补 NUL，按 C 字符串处理
bool extractTag(const char *xml, const char *tag, char *out, size_t cap) {
  if (!xml || !out || !cap) return false;
  char needle[64];
  snprintf(needle, sizeof(needle), ":%s>", tag);
  const char *p = strstr(xml, needle);
  if (!p) {
    snprintf(needle, sizeof(needle), "<%s>", tag);
    p = strstr(xml, needle);
    if (!p) return false;
    p += strlen(needle);
  } else {
    p += strlen(needle);
  }
  while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') ++p;
  const char *end = strstr(p, "</");
  if (!end) return false;
  size_t n = (size_t)(end - p);
  while (n > 0 && (p[n - 1] == ' ' || p[n - 1] == '\n' ||
                   p[n - 1] == '\r' || p[n - 1] == '\t')) --n;
  if (n >= cap) n = cap - 1;
  memcpy(out, p, n);
  out[n] = '\0';
  return n > 0;
}

String makeMsgId() {
  uint8_t r[16];
  esp_fill_random(r, sizeof(r));
  char b[48];   // "urn:uuid:"(9) + 32 hex + NUL = 42
  snprintf(b, sizeof(b),
           "urn:uuid:%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
           r[0], r[1], r[2], r[3], r[4], r[5], (r[6] & 0x0F) | 0x40, r[7],
           (r[8] & 0x3F) | 0x80, r[9], r[10], r[11], r[12], r[13], r[14], r[15]);
  return String(b);
}

String xaddr() {
  const uint32_t ip = localIpv4();
  char host[24];
  snprintf(host, sizeof(host), "%u.%u.%u.%u",
           (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
           (unsigned)((ip >> 8) & 0xFF), (unsigned)(ip & 0xFF));
  String u = "http://";
  u += host;
  u += ":80/wsd/";
  u += s_uuid;
  return u;
}

void refreshIdentity() {
  const char *name = printerIdName();
  if (name && name[0] && strcmp(name, s_lastName) != 0) {
    strlcpy(s_lastName, name, sizeof(s_lastName));
    ++s_metaVer;   // 元数据变化必须递增 MetadataVersion，否则 WSDAPI 用缓存旧值
  }
}

// 构造 ProbeMatches / ResolveMatches / Hello 的 SOAP 包
String buildDiscovery(const char *action, const char *relatesTo, bool isHello) {
  refreshIdentity();
  String x;
  x.reserve(1400);
  x += "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
  x += "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
       " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
       " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\""
       " xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\""
       " xmlns:nprt=\"http://schemas.microsoft.com/windows/2006/08/wdp/print\">";
  x += "<soap:Header>";
  x += "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>";
  x += "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/";
  x += action;
  x += "</wsa:Action>";
  x += "<wsa:MessageID>"; x += makeMsgId(); x += "</wsa:MessageID>";
  if (relatesTo && relatesTo[0]) {
    x += "<wsa:RelatesTo>"; xmlEscape(relatesTo, x); x += "</wsa:RelatesTo>";
  }
  x += "<wsd:AppSequence InstanceId=\"1\" SequenceId=\"urn:uuid:";
  x += s_uuid;
  x += "\" MessageNumber=\""; x += String(++s_msgNum); x += "\"/>";
  x += "</soap:Header><soap:Body>";
  // Hello 的元素本身就是 <wsd:Hello>；只有 ProbeMatches / ResolveMatches
  // 才需要外层集合元素包一层 <wsd:ProbeMatch> / <wsd:ResolveMatch>。
  // 原来 Hello 被写成 <wsd:Hello><wsd:Hello>...</wsd:Hello></wsd:Hello>，
  // Windows WSDAPI 解析失败，设备永远不会出现在自动发现列表。
  x += "<wsd:"; x += action; x += ">";
  if (!isHello) {
    x += "<wsd:";
    x += (strcmp(action, "ProbeMatches") == 0 ? "ProbeMatch" : "ResolveMatch");
    x += ">";
  }
  x += "<wsa:EndpointReference><wsa:Address>urn:uuid:"; x += s_uuid; x += "</wsa:Address></wsa:EndpointReference>";
  x += "<wsd:Types>wsdp:Device nprt:PrintDeviceType</wsd:Types>";
  x += "<wsd:XAddrs>"; x += xaddr(); x += "</wsd:XAddrs>";
  x += "<wsd:MetadataVersion>"; x += String(s_metaVer); x += "</wsd:MetadataVersion>";
  if (!isHello) {
    x += "</wsd:";
    x += (strcmp(action, "ProbeMatches") == 0 ? "ProbeMatch" : "ResolveMatch");
    x += ">";
  }
  x += "</wsd:"; x += action; x += ">";
  x += "</soap:Body></soap:Envelope>";
  return x;
}

void sendUdp(const String &xml, const struct sockaddr_in *to) {
  if (s_sock < 0 || !to || xml.length() == 0) return;
  sendto(s_sock, xml.c_str(), xml.length(), 0,
         reinterpret_cast<const struct sockaddr *>(to), sizeof(*to));
}

void sendHello() {
  if (s_sock < 0 || localIpv4() == 0) return;
  struct sockaddr_in to = {};
  to.sin_family = AF_INET;
  to.sin_port = htons(kWsdPort);
  to.sin_addr.s_addr = inet_addr(kWsdGroup);
  in_addr iface = {};
  iface.s_addr = htonl(localIpv4());
  setsockopt(s_sock, IPPROTO_IP, IP_MULTICAST_IF,
             reinterpret_cast<const char *>(&iface), sizeof(iface));
  const String xml = buildDiscovery("Hello", nullptr, true);
  sendUdp(xml, &to);
  FWLOGD("[wsd] Hello %u B -> %s\n", (unsigned)xml.length(), xaddr().c_str());
}

void handlePacket(const char *pkt, size_t len, const struct sockaddr_in *from) {
  if (len < 40 || !from) return;
  char action[160] = "", msgId[160] = "", types[160] = "", addr[160] = "";
  extractTag(pkt, "Action", action, sizeof(action));
  extractTag(pkt, "MessageID", msgId, sizeof(msgId));
  const char *a = strrchr(action, '/');
  a = a ? a + 1 : action;

  struct sockaddr_in dest = *from;   // 单播回请求者源地址与端口（WS-Discovery 要求）
  if (strcmp(a, "Probe") == 0) {
    extractTag(pkt, "Types", types, sizeof(types));
    // Windows 探查通常带 wsdp:Device；只答自己能提供的类型
    // Windows Probe 发的是 "wsdp:Device"；直接按子串匹配，勿排除带前缀的 QName
    if (types[0] && !strstr(types, "Device") && !strstr(types, "PrintDeviceType")) return;
    if (!msgId[0]) return;
    const String xml = buildDiscovery("ProbeMatches", msgId, false);
    sendUdp(xml, &dest);
    FWLOGD("[wsd] ProbeMatches %u B (RelatesTo=%s)\n", (unsigned)xml.length(), msgId);
  } else if (strcmp(a, "Resolve") == 0) {
    extractTag(pkt, "Address", addr, sizeof(addr));
    if (addr[0] && !strstr(addr, s_uuid)) return;
    if (!msgId[0]) return;
    const String xml = buildDiscovery("ResolveMatches", msgId, false);
    sendUdp(xml, &dest);
    FWLOGD("[wsd] ResolveMatches %u B\n", (unsigned)xml.length());
  }
}

void wsdTask(void *) {
  while (localIpv4() == 0) delay(300);   // 等 STA/AP 拿到 IP 才能填合法 XAddrs

  // wsdBegin 启动时还没有 IP，只能 INADDR_ANY 入组；STA 拿到地址后
  // 再按实际接口加入一次组播，避免 AP+STA 并存时 lwIP 选错接口收不到 Probe。
  struct ip_mreq staMreq = {};
  staMreq.imr_multiaddr.s_addr = inet_addr(kWsdGroup);
  staMreq.imr_interface.s_addr = htonl(localIpv4());
  setsockopt(s_sock, IPPROTO_IP, IP_ADD_MEMBERSHIP,
             reinterpret_cast<const char *>(&staMreq), sizeof(staMreq));

  // 上线连发 3 次 Hello：Windows 打开网络发现时可能错过第一包
  for (int i = 0; i < 3; ++i) {
    sendHello();
    delay(700);
  }
  uint32_t lastHello = millis();

  while (true) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s_sock, &rfds);
    struct timeval tv = {0, 200000};
    const int r = select(s_sock + 1, &rfds, nullptr, nullptr, &tv);
    if (r > 0) {
      static uint8_t pkt[kPktMax];
      struct sockaddr_in from = {};
      socklen_t fromLen = sizeof(from);
      const int n = recvfrom(s_sock, pkt, sizeof(pkt) - 1, 0,
                             reinterpret_cast<struct sockaddr *>(&from), &fromLen);
      if (n > 0) {
        pkt[n] = '\0';
        handlePacket(reinterpret_cast<const char *>(pkt), (size_t)n, &from);
      }
    }
    const uint32_t now = millis();
    if ((uint32_t)(now - lastHello) >= kHelloMs) {
      lastHello = now;
      sendHello();
    }
  }
}

String buildMetadata(const char *relatesTo) {
  refreshIdentity();
  const char *make  = printerIdReady() ? printerIdMake() : "ESP32";
  const char *model = printerIdReady() ? printerIdModel() : "USB Print Server";
  const char *descr = printerIdReady() ? printerIdDescription() : model;
  const char *sn    = printerIdSerial();
  const uint32_t ip = localIpv4();
  char ipStr[24];
  snprintf(ipStr, sizeof(ipStr), "%u.%u.%u.%u",
           (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
           (unsigned)((ip >> 8) & 0xFF), (unsigned)(ip & 0xFF));

  // pnpx:HardwareId / CompatibleId：WSDPRINT 前缀，跟随实际识别出的机型
  String hw = "WSDPRINT\\";
  // ModelName 常已包含厂商名（如 "EPSON L1110 Series"），避免拼出 EPSON_EPSON_...
  const bool modelHasMake = make && make[0] &&
                            strncasecmp(model, make, strlen(make)) == 0;
  if (!modelHasMake) {
    for (const char *p = make; p && *p; ++p) if (isalnum((unsigned char)*p)) hw += *p;
    hw += "_";
  }
  for (const char *p = model; p && *p; ++p) hw += isalnum((unsigned char)*p) ? *p : '_';
  if (hw.length() > 120) hw = hw.substring(0, 120);

  String x;
  x.reserve(2600);
  x += "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
  x += "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
       " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
       " xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\""
       " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\""
       " xmlns:pnpx=\"http://schemas.microsoft.com/windows/pnpx/2005/10\""
       " xmlns:wprt=\"http://schemas.microsoft.com/windows/2006/08/wdp/print\">";
  x += "<soap:Header>";
  x += "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>";
  x += "<wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse</wsa:Action>";
  x += "<wsa:MessageID>"; x += makeMsgId(); x += "</wsa:MessageID>";
  if (relatesTo && relatesTo[0]) {
    x += "<wsa:RelatesTo>"; xmlEscape(relatesTo, x); x += "</wsa:RelatesTo>";
  }
  x += "</soap:Header><soap:Body><wsx:Metadata>";

  x += "<wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice\">";
  x += "<wsd:ThisDevice><wsd:FriendlyName>"; xmlEscape(descr, x);
  x += "</wsd:FriendlyName><wsd:FirmwareVersion>"; x += FW_VERSION;
  x += "</wsd:FirmwareVersion><wsd:SerialNumber>";
  xmlEscape((sn && sn[0]) ? sn : s_uuid, x);
  x += "</wsd:SerialNumber></wsd:ThisDevice></wsx:MetadataSection>";

  x += "<wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel\">";
  x += "<wsd:ThisModel><wsd:Manufacturer>"; xmlEscape(make, x);
  x += "</wsd:Manufacturer><wsd:ModelName xml:lang=\"en\">"; xmlEscape(descr, x);
  x += "</wsd:ModelName><wsd:ModelNumber>"; xmlEscape(model, x);
  x += "</wsd:ModelNumber><wsd:PresentationUrl>http://"; x += ipStr;
  x += "/</wsd:PresentationUrl>";
  x += "<pnpx:DeviceCategory>Printers</pnpx:DeviceCategory>";
  x += "</wsd:ThisModel></wsx:MetadataSection>";

  x += "<wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship\">";
  x += "<wsd:Relationship Type=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/host\">";
  x += "<wsd:Hosted><wsa:EndpointReference><wsa:Address>urn:uuid:";
  x += s_uuid; x += "</wsa:Address></wsa:EndpointReference>";
  x += "<wsd:Types>wprt:PrintDeviceType</wsd:Types>";
  x += "<pnpx:HardwareId>"; xmlEscape(hw, x); x += "</pnpx:HardwareId>";
  x += "<pnpx:CompatibleId>"; xmlEscape(hw, x); x += "</pnpx:CompatibleId>";
  x += "</wsd:Hosted></wsd:Relationship></wsx:MetadataSection>";

  x += "</wsx:Metadata></soap:Body></soap:Envelope>";
  return x;
}

String buildPrinterElements(const char *relatesTo) {
  refreshIdentity();
  const char *name   = printerIdReady() ? printerIdDescription() : "USB Print Server";
  const char *devId  = printerIdDeviceId();
  const bool  color  = printerIdSupportsColor();
  String x;
  x.reserve(1200);
  x += "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
  x += "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
       " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
       " xmlns:wprt=\"http://schemas.microsoft.com/windows/2006/08/wdp/print\">";
  x += "<soap:Header>";
  x += "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>";
  x += "<wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/print/GetPrinterElementsResponse</wsa:Action>";
  x += "<wsa:MessageID>"; x += makeMsgId(); x += "</wsa:MessageID>";
  if (relatesTo && relatesTo[0]) {
    x += "<wsa:RelatesTo>"; xmlEscape(relatesTo, x); x += "</wsa:RelatesTo>";
  }
  x += "</soap:Header><soap:Body><wprt:GetPrinterElementsResponse>";
  x += "<wprt:PrinterElements><wprt:ElementName>wprt:PrinterDescription</wprt:ElementName>";
  x += "<wprt:PrinterDescription>";
  x += "<wprt:PrinterName>"; xmlEscape(name, x); x += "</wprt:PrinterName>";
  x += "<wprt:DeviceId>"; xmlEscape(devId ? devId : "", x); x += "</wprt:DeviceId>";
  x += "<wprt:ColorSupported>"; x += color ? "true" : "false"; x += "</wprt:ColorSupported>";
  x += "<wprt:PagesPerMinute>10</wprt:PagesPerMinute>";
  x += "</wprt:PrinterDescription></wprt:PrinterElements>";
  x += "</wprt:GetPrinterElementsResponse></soap:Body></soap:Envelope>";
  return x;
}

}  // namespace

const char *wsdEndpointUuid() { return s_uuid; }

bool wsdHandleSoap(const char *body, size_t len, String &outXml) {
  if (!body || len < 40) return false;
  String s;
  s.concat(body, len > 8192 ? 8192 : len);
  char action[200] = "", msgId[200] = "";
  extractTag(s.c_str(), "Action", action, sizeof(action));
  extractTag(s.c_str(), "MessageID", msgId, sizeof(msgId));
  if (strstr(action, "/transfer/Get") && !strstr(action, "Response")) {
    outXml = buildMetadata(msgId);
    return true;
  }
  if (strstr(action, "GetPrinterElements") && !strstr(action, "Response")) {
    outXml = buildPrinterElements(msgId);
    return true;
  }
  return false;
}

void wsdBegin() {
  strlcpy(s_uuid, mdnsEndpointUuid(), sizeof(s_uuid));
  s_sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (s_sock < 0) { FWLOGE_LN("[wsd] socket failed"); return; }
  int one = 1;
  setsockopt(s_sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(kWsdPort);
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(s_sock, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) < 0) {
    FWLOGE("[wsd] bind 3702 failed: %d\n", errno);
    close(s_sock);
    s_sock = -1;
    return;
  }
  struct ip_mreq mreq = {};
  mreq.imr_multiaddr.s_addr = inet_addr(kWsdGroup);
  mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  setsockopt(s_sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
  uint8_t ttl = 1;
  setsockopt(s_sock, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

  if (xTaskCreatePinnedToCore(wsdTask, "wsd3702", 5120, nullptr, 2, nullptr,
                              CORE_NET) != pdPASS) {
    sysMonRequestRestart("wsd task failed");
    return;
  }
  FWLOGI("[wsd] WS-Discovery ready on UDP %u, uuid=%s\n",
                (unsigned)kWsdPort, s_uuid);
}
