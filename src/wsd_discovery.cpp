#include "wsd_discovery.h"
#include "config.h"
#include "sysmon.h"
#include "printer_identity.h"
#include "wifi_manager.h"
#include "mdns_responder.h"
#include "net_print.h"
#include "usb_printer.h"

#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include <errno.h>
#include <fcntl.h>
#include <lwip/sockets.h>
#include <ctype.h>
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
constexpr uint16_t    kWsdPrintPort = 8080;   // WS-Print 专用 HTTP（MTOM 流式）
constexpr uint32_t    kHelloMs  = 60000UL;
constexpr size_t      kPktMax   = 2000;

int    s_sock = -1;
char   s_uuid[40] = "";         // 纯 UUID，与 mDNS 共用设备身份
char   s_svcUuid[40] = "";      // hosted 打印服务的独立 EPR（不能与 host 相同）
uint32_t s_msgNum = 1;
// 元数据实体变更后递增。改过 Hosted 地址（80 → 8080 专用端口）必须抬高基线，
// 否则 Windows WSDAPI 会继续用缓存里的旧元数据。
uint32_t s_metaVer = 30;
uint32_t s_nextJobId = 1;  // WS-Print 作业号（CreatePrintJob 返回）

// 最近一个 WS-Print 作业的状态：Windows WSDMON 打印时会用 GetActiveJobs 轮询。
// 8080 服务单任务串行处理且设备同时只跑一个 USB 打印作业，因此只保留最近一条。
enum WsdJobState : uint8_t {
  kWsdJobNone = 0,
  kWsdJobPending,      // CreatePrintJob 已受理，尚未收到文档
  kWsdJobProcessing,   // 正在接收 SendDocument 并送入打印泵
  kWsdJobCompleted,    // 最后一份文档已成功送完
  kWsdJobCanceled,     // 客户端 CancelJob
  kWsdJobAborted,      // 打印机未就绪 / 作业失败
};

struct WsdJobInfo {
  uint32_t    id = 0;
  WsdJobState state = kWsdJobNone;
  uint32_t    bytes = 0;
  uint16_t    docs = 0;
  char        name[64] = "";
  char        user[40] = "";
};
WsdJobInfo s_job;
uint16_t s_eventRateSec = 30;  // SetEventRate 下发的状态推送间隔（秒，1..600）

char   s_lastName[40] = "";

// Windows WSDAPI 的 AppSequence 校验（微软官方文档）：
//  - 同一设备 EPR 下，MessageNumber 低于“上次见过的最大值”的消息直接丢弃；
//  - InstanceId 低于上次见过的值，则忽略消息里广播的 XAddrs。
// 因此两者都必须跨重启单调递增并持久化，否则设备一重启 Windows 就再也不认它。
// 旧固件 MessageNumber 从 1 起、按分钟递增，长期运行可达数十万；基数取 0x40000000
// 保证首次迁移即高于任何历史值。恢复出厂不会清 printsrv-wsd 命名空间，计数器不回退。
constexpr const char *kNvsWsd = "printsrv-wsd";
constexpr uint32_t kInstBase = 0x5A000000UL;
constexpr uint32_t kMsgBase  = 0x40000000UL;
Preferences s_nvs;
bool     s_nvsReady = false;
uint32_t s_instanceId = 0;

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

uint32_t nextMsgNum() {
  ++s_msgNum;
  if (s_msgNum == 0) s_msgNum = kMsgBase + 1;
  if (s_nvsReady) s_nvs.putUInt("msg", s_msgNum);   // 每条消息落盘，重启不回退
  return s_msgNum;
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

// Hosted 打印服务的 HTTP 端点：Windows 通过它发 GetPrinterElements /
// CreatePrintJob / SendDocument。SendDocument 是 MTOM multipart/related 大流，
// 80 端口的 WebServer 会把它当表单拆坏，所以走 8080 专用 HTTP 服务。
String printServiceUrl() {
  const uint32_t ip = localIpv4();
  char host[24];
  snprintf(host, sizeof(host), "%u.%u.%u.%u",
           (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
           (unsigned)((ip >> 8) & 0xFF), (unsigned)(ip & 0xFF));
  String u = "http://";
  u += host;
  u += ":";
  u += String((unsigned)kWsdPrintPort);
  u += "/wsd/";
  u += (s_svcUuid[0] ? s_svcUuid : s_uuid);
  u += "/PrinterService";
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
  // 微软 WSDAPI 示例：Hello 的 To 是 discovery URN；ProbeMatches / ResolveMatches
  // 是单播应答，To 必须是 anonymous 角色。
  if (isHello) {
    x += "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>";
  } else {
    x += "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>";
  }
  x += "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/";
  x += action;
  x += "</wsa:Action>";
  x += "<wsa:MessageID>"; x += makeMsgId(); x += "</wsa:MessageID>";
  if (relatesTo && relatesTo[0]) {
    x += "<wsa:RelatesTo>"; xmlEscape(relatesTo, x); x += "</wsa:RelatesTo>";
  }
  char num[16];
  snprintf(num, sizeof(num), "%lu", (unsigned long)s_instanceId);
  x += "<wsd:AppSequence InstanceId=\""; x += num;
  x += "\" SequenceId=\"urn:uuid:"; x += s_uuid;
  snprintf(num, sizeof(num), "%lu", (unsigned long)nextMsgNum());
  x += "\" MessageNumber=\""; x += num; x += "\"/>";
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
    FWLOGI("[wsd] Probe from %s types=[%s] -> ProbeMatches #%lu (inst=%lu)\n",
           inet_ntoa(from->sin_addr), types[0] ? types : "(any)",
           (unsigned long)s_msgNum, (unsigned long)s_instanceId);
  } else if (strcmp(a, "Resolve") == 0) {
    extractTag(pkt, "Address", addr, sizeof(addr));
    if (addr[0] && !strstr(addr, s_uuid) && !strstr(addr, s_svcUuid)) return;
    if (!msgId[0]) return;
    const String xml = buildDiscovery("ResolveMatches", msgId, false);
    sendUdp(xml, &dest);
    FWLOGI("[wsd] Resolve from %s addr=%s -> ResolveMatches #%lu\n",
           inet_ntoa(from->sin_addr), addr, (unsigned long)s_msgNum);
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
  x.reserve(3400);
  x += "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
  x += "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
       " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
       " xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\""
       " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\""
       " xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\""
       " xmlns:pnpx=\"http://schemas.microsoft.com/windows/pnpx/2005/10\""
       " xmlns:df=\"http://schemas.microsoft.com/windows/2008/09/devicefoundation\""
       " xmlns:wprt=\"http://schemas.microsoft.com/windows/2006/08/wdp/print\">";
  x += "<soap:Header>";
  x += "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>";
  x += "<wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse</wsa:Action>";
  x += "<wsa:MessageID>"; x += makeMsgId(); x += "</wsa:MessageID>";
  if (relatesTo && relatesTo[0]) {
    x += "<wsa:RelatesTo>"; xmlEscape(relatesTo, x); x += "</wsa:RelatesTo>";
  }
  x += "</soap:Header><soap:Body><wsx:Metadata>";

  // 顺序按 Microsoft GetResponse 示例：ThisModel → ThisDevice → Relationship。
  // ThisModel 里 ManufacturerUrl / ModelUrl 不能省：缺了会被 WSDAPI 判为不合规元数据。
  x += "<wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel\">";
  x += "<wsd:ThisModel><wsd:Manufacturer xml:lang=\"en\">"; xmlEscape(make, x);
  x += "</wsd:Manufacturer><wsd:ManufacturerUrl>http://"; x += ipStr;
  x += "/</wsd:ManufacturerUrl><wsd:ModelName xml:lang=\"en\">"; xmlEscape(descr, x);
  x += "</wsd:ModelName><wsd:ModelNumber>"; xmlEscape(model, x);
  x += "</wsd:ModelNumber><wsd:ModelUrl>http://"; x += ipStr;
  x += "/</wsd:ModelUrl><wsd:PresentationUrl>http://"; x += ipStr;
  x += "/</wsd:PresentationUrl>";
  // PnP-X 与 Windows 8+ Device Foundation 两个类别都要给：
  // 前者给 WSD 打印总线驱动，后者给「添加设备」的打印机分类。
  x += "<pnpx:DeviceCategory>Printers</pnpx:DeviceCategory>";
  x += "<df:DeviceCategory>PrintFax.Printer</df:DeviceCategory>";
  x += "</wsd:ThisModel></wsx:MetadataSection>";

  x += "<wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice\">";
  x += "<wsd:ThisDevice><wsd:FriendlyName xml:lang=\"en\">"; xmlEscape(descr, x);
  x += "</wsd:FriendlyName><wsd:FirmwareVersion>"; x += FW_VERSION;
  x += "</wsd:FirmwareVersion><wsd:SerialNumber>";
  xmlEscape((sn && sn[0]) ? sn : s_uuid, x);
  x += "</wsd:SerialNumber></wsd:ThisDevice></wsx:MetadataSection>";

  // 关系段必须同时有 Host（本设备）和 Hosted（打印服务）：
  //  - Hosted 的 EndpointReference 用 HTTP URL，Windows 靠它发 GetPrinterElements；
  //    之前写 urn:uuid 导致 WSDAPI 找不到打印服务，自动发现列表里永远不会出现。
  //  - Hosted 的 Types 是 PrinterServiceType（不是 PrintDeviceType）。
  //  - CompatibleId 用打印服务类型 URI，Windows 用它加载 wsdprint.sys 总线驱动。
  x += "<wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship\">";
  x += "<wsd:Relationship Type=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/host\">";
  x += "<wsd:Host><wsa:EndpointReference><wsa:Address>urn:uuid:";
  x += s_uuid;
  x += "</wsa:Address></wsa:EndpointReference>";
  x += "<wsd:Types>wsdp:Device wprt:PrintDeviceType</wsd:Types>";
  x += "<wsd:ServiceId>uri:"; x += s_uuid; x += "</wsd:ServiceId></wsd:Host>";
  x += "<wsd:Hosted><wsa:EndpointReference><wsa:Address>";
  x += printServiceUrl();
  x += "</wsa:Address></wsa:EndpointReference>";
  x += "<wsd:Types>wprt:PrinterServiceType</wsd:Types>";
  x += "<wsd:ServiceId>uri:"; x += (s_svcUuid[0] ? s_svcUuid : s_uuid);
  x += "/PrinterService</wsd:ServiceId>";
  x += "<pnpx:HardwareId>"; xmlEscape(hw, x); x += "</pnpx:HardwareId>";
  x += "<pnpx:CompatibleId>http://schemas.microsoft.com/windows/2006/08/wdp/print/PrinterServiceType";
  x += "</pnpx:CompatibleId>";
  x += "</wsd:Hosted></wsd:Relationship></wsx:MetadataSection>";

  x += "</wsx:Metadata></soap:Body></soap:Envelope>";
  return x;
}

// CreatePrintJobResponse：Windows WSDMON 打印时先 CreatePrintJob 拿 JobId，
// 随后用同一个 JobId 发 SendDocument，最后一条带 LastDocument=true。
String buildCreateJobResponse(const char *relatesTo, uint32_t jobId) {
  String x;
  x.reserve(700);
  x += "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
  x += "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
       " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
       " xmlns:wprt=\"http://schemas.microsoft.com/windows/2006/08/wdp/print\">";
  x += "<soap:Header>";
  x += "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>";
  x += "<wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/print/CreatePrintJobResponse</wsa:Action>";
  x += "<wsa:MessageID>"; x += makeMsgId(); x += "</wsa:MessageID>";
  if (relatesTo && relatesTo[0]) {
    x += "<wsa:RelatesTo>"; xmlEscape(relatesTo, x); x += "</wsa:RelatesTo>";
  }
  x += "</soap:Header><soap:Body><wprt:CreatePrintJobResponse><wprt:JobId>";
  x += String((unsigned long)jobId);
  x += "</wprt:JobId></wprt:CreatePrintJobResponse></soap:Body></soap:Envelope>";
  return x;
}

String buildPrinterElements(const char *relatesTo, const char *req) {
  refreshIdentity();
  const char *name   = printerIdReady() ? printerIdDescription() : "USB Print Server";
  const char *devId  = printerIdDeviceId();
  const bool  color  = printerIdSupportsColor();

  // 请求体里的 RequestedElements/Name 决定要返回哪些 ElementData。
  // Windows WSDMON 通常请求 wprt:PrinterDescription（用其中的 DeviceId 匹配驱动）。
  String names[8];
  int nNames = 0;
  if (req) {
    const char *p = req;
    while (nNames < 8) {
      const char *a = strstr(p, ":Name>");
      if (!a) break;
      const char *v = a + 6;
      const char *e = strchr(v, '<');
      if (!e) break;
      while (v < e && (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n')) ++v;
      while (e > v && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) --e;
      if (e > v) {
        names[nNames].concat(v, (unsigned)(e - v));
        ++nNames;
      }
      p = e;
    }
  }
  if (nNames == 0) {
    names[0] = "wprt:PrinterDescription";
    nNames = 1;
  }

  String x;
  x.reserve(2600);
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
  x += "</soap:Header><soap:Body><wprt:GetPrinterElementsResponse><wprt:PrinterElements>";

  // WS-Print 规范：PrinterElements 里每项是 ElementData(Name=QName, Valid=bool)，
  // 不是裸的 ElementName + 元素。只有 PrinterDescription 有内容，其余回 Valid=false。
  for (int i = 0; i < nNames; ++i) {
    const int colon = names[i].indexOf(':');
    const String local = colon >= 0 ? names[i].substring(colon + 1) : names[i];
    const bool isDesc = local == "PrinterDescription";
    x += "<wprt:ElementData Name=\"wprt:"; xmlEscape(local, x);
    x += "\" Valid=\""; x += isDesc ? "true" : "false"; x += "\">";
    if (isDesc) {
      x += "<wprt:PrinterDescription>";
      x += "<wprt:ColorSupported>"; x += color ? "true" : "false"; x += "</wprt:ColorSupported>";
      x += "<wprt:DeviceId>"; xmlEscape(devId ? devId : "", x); x += "</wprt:DeviceId>";
      x += "<wprt:MultipleDocumentJobsSupported>false</wprt:MultipleDocumentJobsSupported>";
      x += "<wprt:PagesPerMinute>10</wprt:PagesPerMinute>";
      if (color) x += "<wprt:PagesPerMinuteColor>10</wprt:PagesPerMinuteColor>";
      x += "<wprt:PrinterName xml:lang=\"en\">"; xmlEscape(name, x); x += "</wprt:PrinterName>";
      x += "<wprt:PrinterInfo xml:lang=\"en\">"; xmlEscape(name, x); x += "</wprt:PrinterInfo>";
      x += "<wprt:PrinterLocation xml:lang=\"en\"></wprt:PrinterLocation>";
      x += "</wprt:PrinterDescription>";
    }
    x += "</wprt:ElementData>";
  }
  x += "</wprt:PrinterElements></wprt:GetPrinterElementsResponse></soap:Body></soap:Envelope>";
  return x;
}

}  // namespace

// ============================================================================
// WS-Print hosted 服务（专用 HTTP 8080）
//
// Windows WSDMON 的打印流程（实测抓包）：
//   1) POST application/soap+xml   GetPrinterElements → 200 PrinterDescription
//   2) POST application/soap+xml   CreatePrintJob      → 200 JobId
//   3) POST multipart/related       SendDocument       → 200 SendDocumentResponse
//      XOP 格式：part1 = application/xop+xml（含 JobId / LastDocument /
//      DocumentData 的 xop:Include 引用）；part2 = 二进制文档流（ESC/P-R 等）
//   4) POST application/soap+xml   CancelJob           → 200 CancelJobResponse
//
// 8080 端口用独立的轻量 HTTP 服务：80 端口 Arduino WebServer 会把
// multipart/related 当 multipart/form-data 拆开，拿不到二进制流；
// 这里则把 SendDocument 的 part2 边收边喂进 netPrintRunJob → USB 打印。
// ============================================================================
namespace {

constexpr size_t   kWspSoapMax   = 12288;   // 单个 SOAP part 上限（实测 ~3-5 KB）
constexpr size_t   kWspBodyMax   = 8192;    // 非 multipart 请求体上限（CreatePrintJob ~1 KB）
constexpr uint32_t kWspIoTimeout = 30000;

int    s_wspListener = -1;
char   s_wspBoundary[80] = "";
char   s_wspSoap[kWspSoapMax];
char   s_wspBody[kWspBodyMax];

// newlib 不保证提供 strcasestr
bool wsContainsNoCase(const char *hay, const char *needle) {
  if (!hay || !needle || !*needle) return false;
  for (const char *h = hay; *h; ++h) {
    const char *p = h, *q = needle;
    while (*p && *q && tolower((unsigned char)*p) == tolower((unsigned char)*q)) { ++p; ++q; }
    if (!*q) return true;
  }
  return false;
}

const char *wsFindNoCase(const char *hay, const char *needle) {
  if (!hay || !needle || !*needle) return nullptr;
  for (const char *h = hay; *h; ++h) {
    const char *p = h, *q = needle;
    while (*p && *q && tolower((unsigned char)*p) == tolower((unsigned char)*q)) { ++p; ++q; }
    if (!*q) return h;
  }
  return nullptr;
}

struct WspConn {
  int      fd = -1;
  uint8_t  buf[1024];
  size_t   len = 0, pos = 0;
  bool     chunked = false;
  long     bodyRemain = 0;       // Content-Length 剩余
  long     chunkRemain = 0;
  bool     afterChunkCrlf = false;
  bool     chunkEof = false;
  bool     bodyEof = false;
};

int wspSockByte(WspConn &c, uint32_t timeoutMs) {
  if (c.pos < c.len) return c.buf[c.pos++];
  c.pos = c.len = 0;
  const uint32_t t0 = millis();
  for (;;) {
    const int n = recv(c.fd, c.buf, sizeof(c.buf), 0);
    if (n > 0) { c.len = (size_t)n; c.pos = 1; return c.buf[0]; }
    if (n == 0) return -1;
    if (errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR) {
      if ((uint32_t)(millis() - t0) > timeoutMs) return -2;
      sysMonFeed();
      vTaskDelay(pdMS_TO_TICKS(2));
      continue;
    }
    return -2;
  }
}

// 读一行（\r\n 或 \n 结尾）；返回 1 成功 / 0 超长 / -1 EOF / -2 错误
int wspSockLine(WspConn &c, char *out, size_t cap, uint32_t timeoutMs) {
  size_t k = 0;
  for (;;) {
    const int b = wspSockByte(c, timeoutMs);
    if (b == -1) return -1;
    if (b == -2) return -2;
    if (b == '\n') break;
    if (b != '\r' && k + 1 < cap) out[k++] = (char)b;
  }
  out[k] = '\0';
  return 1;
}

// 从 HTTP body 取一个字节；自动处理 Content-Length 与 chunked 两种 framing。
// 返回 0..255 / -1 正常结束 / -2 错误
int wspBodyByte(WspConn &c, uint32_t timeoutMs) {
  if (c.bodyEof) return -1;
  if (!c.chunked) {
    if (c.bodyRemain <= 0) { c.bodyEof = true; return -1; }
    const int b = wspSockByte(c, timeoutMs);
    if (b < 0) { c.bodyEof = true; return b == -1 ? -1 : -2; }
    --c.bodyRemain;
    if (c.bodyRemain == 0) c.bodyEof = true;
    return b;
  }
  for (;;) {
    if (c.chunkEof) return -1;
    if (c.chunkRemain > 0) {
      const int b = wspSockByte(c, timeoutMs);
      if (b < 0) return -2;
      --c.chunkRemain;
      if (c.chunkRemain == 0) c.afterChunkCrlf = true;
      return b;
    }
    if (c.afterChunkCrlf) {
      int b = wspSockByte(c, timeoutMs);
      if (b < 0) return -2;
      if (b == '\r') {
        b = wspSockByte(c, timeoutMs);
        if (b != '\n') return -2;
      } else if (b != '\n') return -2;
      c.afterChunkCrlf = false;
    }
    char line[48];
    size_t k = 0;
    for (;;) {
      const int b = wspSockByte(c, timeoutMs);
      if (b < 0) return -2;
      if (b == '\n') break;
      if (b != '\r' && k + 1 < sizeof(line)) line[k++] = (char)b;
    }
    line[k] = '\0';
    char *end = nullptr;
    const long sz = strtol(line, &end, 16);
    if (end == line || sz < 0) return -2;
    if (sz == 0) {
      // trailers（通常为空行）
      for (int guard = 0; guard < 16; ++guard) {
        size_t kk = 0;
        int b;
        do {
          b = wspSockByte(c, timeoutMs);
          if (b < 0) return -2;
          if (b != '\r' && b != '\n' && kk + 1 < sizeof(line)) line[kk++] = (char)b;
        } while (b != '\n');
        if (kk == 0) break;
      }
      c.chunkEof = true;
      c.bodyEof = true;
      return -1;
    }
    c.chunkRemain = sz;
  }
}

int wspBodyLine(WspConn &c, char *out, size_t cap, uint32_t timeoutMs) {
  size_t k = 0;
  for (;;) {
    const int b = wspBodyByte(c, timeoutMs);
    if (b < 0) return b;
    if (b == '\n') break;
    if (b != '\r' && k + 1 < cap) out[k++] = (char)b;
  }
  out[k] = '\0';
  return 1;
}

void wspDrainBody(WspConn &c, uint32_t budgetMs) {
  const uint32_t t0 = millis();
  for (int i = 0; i < 2048; ++i) {
    const int b = wspBodyByte(c, 150);
    if (b < 0) break;
    if ((uint32_t)(millis() - t0) > budgetMs) break;
  }
}

bool wspSendAll(int fd, const uint8_t *data, size_t len) {
  const uint32_t t0 = millis();
  size_t off = 0;
  while (off < len) {
    const int n = send(fd, data + off, len - off, 0);
    if (n > 0) { off += (size_t)n; continue; }
    if (n < 0 && (errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR)) {
      if ((uint32_t)(millis() - t0) > 10000) return false;
      sysMonFeed();
      vTaskDelay(pdMS_TO_TICKS(2));
      continue;
    }
    return false;
  }
  return true;
}

void wspSendCounted(int fd, int code, const char *reason, const char *ctype,
                    const uint8_t *body, size_t blen) {
  char hdr[320];
  const int h = snprintf(hdr, sizeof(hdr),
      "HTTP/1.1 %d %s\r\n"
      "Content-Type: %s\r\n"
      "Content-Length: %u\r\n"
      "Connection: close\r\n"
      "Cache-Control: no-store\r\n"
      "\r\n", code, reason, ctype, (unsigned)blen);
  if (h <= 0) return;
  if (!wspSendAll(fd, (const uint8_t *)hdr, (size_t)h)) return;
  if (blen) wspSendAll(fd, body, blen);
}

void wspSendSoap(int fd, const String &xml) {
  wspSendCounted(fd, 200, "OK", "application/soap+xml; charset=utf-8",
                 (const uint8_t *)xml.c_str(), xml.length());
}

// 通用 WS-Print 响应信封
String wsPrintEnvelope(const char *actionResp, const char *relatesTo,
                       const char *bodyXml) {
  String x;
  x.reserve(900);
  x += "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
  x += "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
       " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
       " xmlns:wprt=\"http://schemas.microsoft.com/windows/2006/08/wdp/print\">";
  x += "<soap:Header>";
  x += "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>";
  x += "<wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/print/";
  x += actionResp;
  x += "</wsa:Action>";
  x += "<wsa:MessageID>"; x += makeMsgId(); x += "</wsa:MessageID>";
  if (relatesTo && relatesTo[0]) {
    x += "<wsa:RelatesTo>"; xmlEscape(relatesTo, x); x += "</wsa:RelatesTo>";
  }
  x += "</soap:Header><soap:Body>";
  x += bodyXml;
  x += "</soap:Body></soap:Envelope>";
  return x;
}

// WS-Print SOAP Fault（例如打印机未就绪 / 正忙）：让 Windows 打印队列报错并保留作业
String wsPrintFault(const char *subcode, const char *reason) {
  String x;
  x.reserve(700);
  x += "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
  x += "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
       " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
       " xmlns:wprt=\"http://schemas.microsoft.com/windows/2006/08/wdp/print\">";
  x += "<soap:Body><soap:Fault><soap:Code><soap:Value>soap:Receiver</soap:Value>";
  x += "<soap:Subcode><soap:Value>wprt:"; x += subcode;
  x += "</soap:Value></soap:Subcode></soap:Code><soap:Reason><soap:Text xml:lang=\"en\">";
  xmlEscape(reason, x);
  x += "</soap:Text></soap:Reason></soap:Fault></soap:Body></soap:Envelope>";
  return x;
}

const char *wsdJobStateToken(WsdJobState s) {
  switch (s) {
    case kWsdJobPending:    return "Pending";
    case kWsdJobProcessing: return "Processing";
    case kWsdJobCompleted:  return "Completed";
    case kWsdJobCanceled:   return "Canceled";
    case kWsdJobAborted:    return "Aborted";
    default:                return "Completed";
  }
}

bool wsdJobActive(WsdJobState s) {
  return s == kWsdJobPending || s == kWsdJobProcessing;
}

// GetActiveJobsResponse（WS-Print v1.0）：ActiveJobs 里只放未终结的作业
// （Pending / Processing）。作业已 Completed/Aborted/Canceled 时返回空列表，
// Windows 由此知道队列里已没有活动作业。
String buildActiveJobsResponse(const char *relatesTo) {
  String body;
  body.reserve(700);
  body += "<wprt:GetActiveJobsResponse><wprt:ActiveJobs>";
  if (wsdJobActive(s_job.state)) {
    body += "<wprt:JobSummary><wprt:JobId>";
    body += String((unsigned long)s_job.id);
    body += "</wprt:JobId><wprt:JobState>";
    body += wsdJobStateToken(s_job.state);
    body += "</wprt:JobState><wprt:JobStateReasons><wprt:JobStateReason>";
    body += (s_job.state == kWsdJobPending) ? "JobIncoming" : "JobPrinting";
    body += "</wprt:JobStateReason></wprt:JobStateReasons><wprt:JobName>";
    xmlEscape(s_job.name[0] ? s_job.name : "Print Job", body);
    body += "</wprt:JobName><wprt:JobOriginatingUserName>";
    xmlEscape(s_job.user, body);
    body += "</wprt:JobOriginatingUserName><wprt:KOctetsProcessed>";
    body += String((unsigned long)((s_job.bytes + 1023) / 1024));
    body += "</wprt:KOctetsProcessed><wprt:MediaSheetsCompleted>0</wprt:MediaSheetsCompleted>";
    body += "<wprt:NumberOfDocuments>0</wprt:NumberOfDocuments></wprt:JobSummary>";
  }
  body += "</wprt:ActiveJobs></wprt:GetActiveJobsResponse>";
  return wsPrintEnvelope("GetActiveJobsResponse", relatesTo, body.c_str());
}

// ---- MIME part 流式扫描：把 "\r\n--boundary" 之前的数据吐给调用者 --------
// 逐字节状态机（模式首字节 \r 无自重叠），绝不预读超过边界，边界之后
// 的紧跟字节仍留在 body 流里给下一段解析。
struct WspMime {
  WspConn *c = nullptr;
  char     pat[128];
  size_t   plen = 0;
  char     hold[128];
  size_t   k = 0;
  bool     ended = false;
  uint8_t  out[256];
  size_t   outLen = 0, outPos = 0;
  uint32_t timeoutMs = kWspIoTimeout;
};

void wspMimeInit(WspMime &m, WspConn *c, const char *boundary, uint32_t t) {
  m = WspMime();
  m.c = c;
  m.timeoutMs = t;
  const int n = snprintf(m.pat, sizeof(m.pat), "\r\n--%s", boundary);
  m.plen = (n > 0 && (size_t)n < sizeof(m.pat)) ? (size_t)n : 0;
}

// >0 数据字节；0 part 结束（含边界已消费）；-2 错误
int wspMimeNext(WspMime &m, uint8_t *dst, size_t max) {
  size_t got = 0;
  while (got < max) {
    if (m.outPos < m.outLen) {
      size_t n = m.outLen - m.outPos;
      if (n > max - got) n = max - got;
      memcpy(dst + got, m.out + m.outPos, n);
      m.outPos += n;
      got += n;
      continue;
    }
    if (m.ended) break;
    m.outLen = m.outPos = 0;
    while (m.outLen == 0 && !m.ended) {
      const int b = wspBodyByte(*m.c, m.timeoutMs);
      if (b == -1) {
        // 没有边界就 EOF：把暂存的部分匹配当数据交付，然后结束
        if (m.k) { memcpy(m.out, m.hold, m.k); m.outLen = m.k; m.k = 0; }
        m.ended = true;
        break;
      }
      if (b < 0) return -2;
      const char ch = (char)b;
      if (m.plen && m.k < m.plen && ch == m.pat[m.k]) {
        m.hold[m.k++] = ch;
        if (m.k == m.plen) { m.ended = true; m.k = 0; }
      } else {
        if (m.k) { memcpy(m.out + m.outLen, m.hold, m.k); m.outLen += m.k; m.k = 0; }
        if (m.plen && ch == m.pat[0]) {
          m.hold[m.k++] = ch;
        } else if (m.outLen < sizeof(m.out)) {
          m.out[m.outLen++] = (uint8_t)ch;
        }
      }
    }
    if (m.outLen == 0 && m.ended) break;
  }
  return (int)got;
}

// SendDocument 的文档数据源：MIME part2 → 打印泵
int wspDocRead(void *ctx, uint8_t *buf, size_t max) {
  WspMime *m = static_cast<WspMime *>(ctx);
  const int n = wspMimeNext(*m, buf, max);
  if (n < 0) return -2;
  if (n > 0) return n;
  return m->ended ? 0 : -1;
}

struct WspSendState {
  WspConn *c = nullptr;
  char     msgId[160] = "";
  bool     replied = false;
};

// 文档字节全部进 spool 后立即回 SendDocumentResponse（不等 USB 慢慢吐完），
// 避免大作业 HTTP 超时被 Windows 重发整份作业导致重复打印。
void wspOnDocEof(void *p) {
  WspSendState *st = static_cast<WspSendState *>(p);
  if (st->replied) return;
  st->replied = true;
  // 此时 MIME 边界已消费，body 里只剩结尾的 "--\r\n"（或下一 part 头），读掉保持协议干净
  wspDrainBody(*st->c, 500);
  String x = wsPrintEnvelope("SendDocumentResponse", st->msgId, "<wprt:SendDocumentResponse/>");
  wspSendSoap(st->c->fd, x);
  FWLOGI("[wsd] SendDocument -> 200 (%u B)\n", (unsigned)x.length());
}

void wspHandleMultipart(WspConn &c, const char *boundary, const char *srcIp) {
  char line[320];
  // 找起始边界行 "--boundary"
  bool found = false;
  for (int i = 0; i < 100; ++i) {
    const int r = wspBodyLine(c, line, sizeof(line), kWspIoTimeout);
    if (r != 1) return;
    if (!strncmp(line, "--", 2) && !strcmp(line + 2, boundary)) { found = true; break; }
  }
  if (!found) { FWLOGI("[wsd] multipart: start boundary not found\n"); return; }

  char action[160] = "", msgId[160] = "", fmt[80] = "";
  char jobId[24] = "", lastDoc[12] = "";
  bool docStarted = false;

  for (int part = 0; part < 6; ++part) {
    // part 头
    char ctype[120] = "", cid[96] = "", cte[48] = "";
    for (int h = 0; h < 40; ++h) {
      const int r = wspBodyLine(c, line, sizeof(line), kWspIoTimeout);
      if (r != 1) return;
      if (line[0] == '\0') break;
      if (!strncasecmp(line, "Content-Type:", 13)) {
        const char *v = line + 13; while (*v == ' ') ++v;
        strlcpy(ctype, v, sizeof(ctype));
      } else if (!strncasecmp(line, "Content-ID:", 11)) {
        const char *v = line + 11; while (*v == ' ') ++v;
        strlcpy(cid, v, sizeof(cid));
      } else if (!strncasecmp(line, "Content-Transfer-Encoding:", 25)) {
        const char *v = line + 25; while (*v == ' ') ++v;
        strlcpy(cte, v, sizeof(cte));
      }
    }
    FWLOGI("[wsd] multipart part%d ctype=[%s] cid=[%s] cte=[%s]\n",
           part, ctype, cid, cte);

    const bool isSoap = (part == 0) || strstr(ctype, "xop+xml") ||
                        strstr(ctype, "soap+xml") ||
                        (!strstr(ctype, "octet-stream") && strstr(ctype, "xml"));

    if (isSoap) {
      WspMime m;
      wspMimeInit(m, &c, boundary, kWspIoTimeout);
      size_t len = 0;
      bool overflow = false;
      for (int guard = 0; guard < 128; ++guard) {
        uint8_t tmp[1024];
        const int n = wspMimeNext(m, tmp, sizeof(tmp));
        if (n < 0) { FWLOGI("[wsd] multipart soap read err\n"); return; }
        if (n == 0) break;
        if (len + (size_t)n + 1 >= sizeof(s_wspSoap)) { overflow = true; break; }
        memcpy(s_wspSoap + len, tmp, (size_t)n);
        len += (size_t)n;
      }
      if (overflow) {
        FWLOGI("[wsd] multipart soap part too large\n");
        wspDrainBody(c, 1000);
        String f = wsPrintFault("ClientErrorInvalidArgs", "soap part too large");
        wspSendCounted(c.fd, 500, "Internal Server Error", "application/soap+xml; charset=utf-8",
                       (const uint8_t *)f.c_str(), f.length());
        return;
      }
      s_wspSoap[len] = '\0';
      extractTag(s_wspSoap, "Action", action, sizeof(action));
      extractTag(s_wspSoap, "MessageID", msgId, sizeof(msgId));
      extractTag(s_wspSoap, "Format", fmt, sizeof(fmt));
      extractTag(s_wspSoap, "JobId", jobId, sizeof(jobId));
      extractTag(s_wspSoap, "LastDocument", lastDoc, sizeof(lastDoc));
      FWLOGI("[wsd] part SOAP %u B action=[%s] job=%s last=%s fmt=[%s]\n",
             (unsigned)len, action, jobId, lastDoc, fmt);

      // 边界之后的 2 字节： "--" 结束 / "\r\n" 进入下一 part
      int b1 = wspBodyByte(c, kWspIoTimeout);
      if (b1 < 0) return;
      if (b1 == '-') { wspBodyByte(c, kWspIoTimeout); wspDrainBody(c, 300); return; }
      if (b1 == '\r') { wspBodyByte(c, kWspIoTimeout); continue; }
      if (b1 == '\n') continue;
      FWLOGI("[wsd] multipart: bad delimiter %02x\n", b1);
      return;
    }

    // 文档 part：只有 SendDocument 才把它送打印泵
    if (!strstr(action, "SendDocument")) {
      FWLOGI("[wsd] multipart: ignore non-document part for action=[%s]\n", action);
      return;
    }
    if (docStarted) { FWLOGI("[wsd] multipart: extra document part ignored\n"); return; }
    docStarted = true;

    const uint32_t jid = (uint32_t)strtoul(jobId, nullptr, 10);
    const bool isLastDoc = (lastDoc[0] == '\0') || !strcasecmp(lastDoc, "true") ||
                           !strcmp(lastDoc, "1");

    if (!usbPrinterReady()) {
      FWLOGI("[wsd] SendDocument: printer not ready -> fault\n");
      if (jid && s_job.id == jid) s_job.state = kWsdJobAborted;
      wspDrainBody(c, 1000);
      String f = wsPrintFault("ServerErrorDeviceError", "printer not ready");
      wspSendCounted(c.fd, 500, "Internal Server Error", "application/soap+xml; charset=utf-8",
                     (const uint8_t *)f.c_str(), f.length());
      return;
    }
    if (netPrintBusy()) {
      FWLOGI("[wsd] SendDocument: busy -> fault\n");
      if (jid && s_job.id == jid) s_job.state = kWsdJobAborted;
      wspDrainBody(c, 1000);
      String f = wsPrintFault("ServerErrorDeviceBusy", "printer busy");
      wspSendCounted(c.fd, 500, "Internal Server Error", "application/soap+xml; charset=utf-8",
                     (const uint8_t *)f.c_str(), f.length());
      return;
    }

    WspMime m;
    wspMimeInit(m, &c, boundary, kWspIoTimeout);
    WspSendState st;
    st.c = &c;
    strlcpy(st.msgId, msgId, sizeof(st.msgId));
    if (jid && s_job.id == jid) s_job.state = kWsdJobProcessing;
    netPrintSetJobSource(srcIp);
    FWLOGI("[wsd] SendDocument start job=%s src=%s\n", jobId, srcIp);
    const uint32_t t0 = millis();
    const bool ok = netPrintRunJob(wspDocRead, &m, "WSD", wspOnDocEof, &st);
    const LastJobInfo lj = netPrintLastJob();
    FWLOGI("[wsd] SendDocument done ok=%d %lu B %lu ms (%s)\n",
           ok ? 1 : 0, (unsigned long)lj.bytes, (unsigned long)(millis() - t0),
           lj.why[0] ? lj.why : "-");
    if (jid && s_job.id == jid) {
      s_job.bytes = lj.bytes;
      if (ok) {
        if (s_job.docs < 0xFFFF) ++s_job.docs;
        // 还有后续文档时保持活动态（Processing），否则本次作业完成
        s_job.state = isLastDoc ? kWsdJobCompleted : kWsdJobProcessing;
      } else {
        s_job.state = kWsdJobAborted;
      }
    }
    if (!st.replied) {
      if (!ok) {
        String f = wsPrintFault("ServerErrorTemporaryError", "print job failed");
        wspSendCounted(c.fd, 500, "Internal Server Error", "application/soap+xml; charset=utf-8",
                       (const uint8_t *)f.c_str(), f.length());
      } else {
        wspDrainBody(c, 500);
        String x = wsPrintEnvelope("SendDocumentResponse", msgId, "<wprt:SendDocumentResponse/>");
        wspSendSoap(c.fd, x);
      }
    }
    return;
  }
}

// ---- WS-Eventing（Windows WSDMON 打印前必做 Subscribe，失败则作业卡在 Printing）
bool wsEventingHandle(const char *body, String &out) {
  char action[200] = "", msgId[200] = "";
  extractTag(body, "Action", action, sizeof(action));
  extractTag(body, "MessageID", msgId, sizeof(msgId));
  const bool isSubscribe = strstr(action, "/eventing/Subscribe") != nullptr;
  const bool isRenew = strstr(action, "/eventing/Renew") != nullptr;
  const bool isUnsubscribe = strstr(action, "/eventing/Unsubscribe") != nullptr;
  if (!isSubscribe && !isRenew && !isUnsubscribe) return false;

  out = "";
  out.reserve(1100);
  out += "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
  out += "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
         " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
         " xmlns:wse=\"http://schemas.xmlsoap.org/ws/2004/08/eventing\">";
  out += "<soap:Header>";
  out += "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>";
  out += "<wsa:Action>http://schemas.xmlsoap.org/ws/2004/08/eventing/";
  out += isSubscribe ? "SubscribeResponse" : (isRenew ? "RenewResponse" : "UnsubscribeResponse");
  out += "</wsa:Action>";
  out += "<wsa:MessageID>"; out += makeMsgId(); out += "</wsa:MessageID>";
  if (msgId[0]) { out += "<wsa:RelatesTo>"; xmlEscape(msgId, out); out += "</wsa:RelatesTo>"; }
  out += "</soap:Header><soap:Body>";

  if (isSubscribe) {
    // SubscriptionManager 指回本机 8080：Renew / Unsubscribe 会 POST 到这里
    String mgr = printServiceUrl();
    const int cut = mgr.lastIndexOf("/PrinterService");
    if (cut > 0) mgr.remove(cut);
    mgr += "/SubscriptionManager";
    char subId[48];
    const char *u = s_uuid;
    snprintf(subId, sizeof(subId), "urn:uuid:%s", u);
    out += "<wse:SubscribeResponse><wse:SubscriptionManager><wsa:Address>";
    xmlEscape(mgr.c_str(), out);
    out += "</wsa:Address><wsa:ReferenceParameters><wse:Identifier>";
    out += subId;
    out += "</wse:Identifier></wsa:ReferenceParameters></wse:SubscriptionManager>";
    out += "<wse:Expires>PT1H</wse:Expires></wse:SubscribeResponse>";
  } else if (isRenew) {
    out += "<wse:RenewResponse><wse:Expires>PT1H</wse:Expires></wse:RenewResponse>";
  } else {
    out += "<wse:UnsubscribeResponse/>";
  }
  out += "</soap:Body></soap:Envelope>";
  return true;
}

// 普通 SOAP 请求（GetPrinterElements / CreatePrintJob / CancelJob …）
void wspHandleSoap(WspConn &c) {
  size_t len = 0;
  for (;;) {
    const int b = wspBodyByte(c, kWspIoTimeout);
    if (b == -1) break;
    if (b == -2) return;
    if (len + 1 >= sizeof(s_wspBody)) {
      FWLOGI("[wsd] SOAP body too large (>%u)\n", (unsigned)sizeof(s_wspBody));
      String f = wsPrintFault("ClientErrorInvalidArgs", "soap body too large");
      wspSendCounted(c.fd, 500, "Internal Server Error", "application/soap+xml; charset=utf-8",
                     (const uint8_t *)f.c_str(), f.length());
      return;
    }
    s_wspBody[len++] = (char)b;
  }
  s_wspBody[len] = '\0';
  String xml;
  if (wsEventingHandle(s_wspBody, xml)) {
    wspSendSoap(c.fd, xml);
    FWLOGI("[wsd] eventing -> 200 %u B\n", (unsigned)xml.length());
    return;
  }
  if (!wsdHandleSoap(s_wspBody, len, xml)) {
    char action[160] = "";
    extractTag(s_wspBody, "Action", action, sizeof(action));
    FWLOGI("[wsd] soap unsupported action=[%s] len=%u\n", action, (unsigned)len);
    String f = wsPrintFault("ActionNotSupported", "unsupported action");
    wspSendCounted(c.fd, 500, "Internal Server Error", "application/soap+xml; charset=utf-8",
                   (const uint8_t *)f.c_str(), f.length());
    return;
  }
  wspSendSoap(c.fd, xml);
  FWLOGI("[wsd] soap -> 200 %u B\n", (unsigned)xml.length());
}

bool wspExtractBoundary(const char *ctype, char *out, size_t cap) {
  const char *p = wsFindNoCase(ctype, "boundary=");
  if (!p) return false;
  p += 9;
  if (*p == '"') {
    ++p;
    const char *e = strchr(p, '"');
    if (!e) return false;
    const size_t n = (size_t)(e - p);
    if (n == 0 || n >= cap) return false;
    memcpy(out, p, n); out[n] = '\0';
    return true;
  }
  size_t n = 0;
  while (p[n] && p[n] != ';' && p[n] != ' ' && p[n] != '\r' && p[n] != '\n' && n + 1 < cap) {
    out[n] = p[n]; ++n;
  }
  out[n] = '\0';
  return n > 0;
}

void wspHandleConn(int fd, const char *srcIp) {
  WspConn c;
  c.fd = fd;
  // 阻塞式 stderr：设成非阻塞，统一由 wspSockByte 的轮询+超时控制
  fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
  int nodelay = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

  char line[512];
  if (wspSockLine(c, line, sizeof(line), 10000) != 1) return;
  char method[12] = "", path[128] = "";
  {
    char *sp = strchr(line, ' ');
    if (!sp) return;
    size_t ml = (size_t)(sp - line);
    if (ml >= sizeof(method)) ml = sizeof(method) - 1;
    memcpy(method, line, ml); method[ml] = '\0';
    const char *u = sp + 1;
    const char *e = strchr(u, ' ');
    size_t pl = e ? (size_t)(e - u) : strlen(u);
    if (pl >= sizeof(path)) pl = sizeof(path) - 1;
    memcpy(path, u, pl); path[pl] = '\0';
  }

  char ctype[256] = "";
  long contentLen = -1;
  bool expect100 = false;
  for (int i = 0; i < 64; ++i) {
    if (wspSockLine(c, line, sizeof(line), 10000) != 1) return;
    if (line[0] == '\0') break;
    if (!strncasecmp(line, "Content-Type:", 13)) {
      const char *v = line + 13; while (*v == ' ') ++v;
      strlcpy(ctype, v, sizeof(ctype));
    } else if (!strncasecmp(line, "Content-Length:", 15)) {
      contentLen = atol(line + 15);
    } else if (!strncasecmp(line, "Transfer-Encoding:", 18)) {
      if (wsContainsNoCase(line + 18, "chunked")) c.chunked = true;
    } else if (!strncasecmp(line, "Expect:", 7)) {
      if (wsContainsNoCase(line + 7, "100-continue")) expect100 = true;
    }
  }
  if (expect100) {
    static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
    wspSendAll(fd, (const uint8_t *)cont, sizeof(cont) - 1);
  }

  if (!strcmp(method, "GET") || !strcmp(method, "HEAD")) {
    static const char page[] =
        "USB Print Server - WS-Print endpoint (WS-Discovery + SOAP/mtom).";
    wspSendCounted(fd, 200, "OK", "text/plain; charset=utf-8",
                   (const uint8_t *)page, sizeof(page) - 1);
    return;
  }
  if (strcmp(method, "POST") != 0) {
    wspSendCounted(fd, 405, "Method Not Allowed", "text/plain", (const uint8_t *)"POST only", 9);
    return;
  }

  if (!c.chunked) {
    if (contentLen < 0) {
      wspSendCounted(fd, 411, "Length Required", "text/plain", (const uint8_t *)"no length", 9);
      return;
    }
    c.bodyRemain = contentLen;
  }

  FWLOGI("[wsd] WSPrint HTTP POST %s clen=%ld chunked=%d ct=[%s] src=%s\n",
         path, contentLen, c.chunked ? 1 : 0, ctype, srcIp);

  if (wsContainsNoCase(ctype, "multipart/")) {
    if (!wspExtractBoundary(ctype, s_wspBoundary, sizeof(s_wspBoundary))) {
      FWLOGI("[wsd] WSPrint no boundary in ct\n");
      wspSendCounted(fd, 400, "Bad Request", "text/plain", (const uint8_t *)"bad boundary", 12);
      return;
    }
    wspHandleMultipart(c, s_wspBoundary, srcIp);
  } else {
    wspHandleSoap(c);
  }
}

void wspListenerTask(void *) {
  sysMonTaskRegister();
  for (;;) {
    if (s_wspListener < 0) { vTaskDelay(pdMS_TO_TICKS(500)); continue; }
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s_wspListener, &rfds);
    struct timeval tv = {0, 200000};
    const int r = select(s_wspListener + 1, &rfds, nullptr, nullptr, &tv);
    if (r <= 0) { sysMonFeed(); continue; }
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    const int fd = accept(s_wspListener, reinterpret_cast<struct sockaddr *>(&sa), &sl);
    if (fd < 0) continue;
    char ip[16];
    snprintf(ip, sizeof(ip), "%u.%u.%u.%u",
             (unsigned)(sa.sin_addr.s_addr & 0xFF),
             (unsigned)((sa.sin_addr.s_addr >> 8) & 0xFF),
             (unsigned)((sa.sin_addr.s_addr >> 16) & 0xFF),
             (unsigned)((sa.sin_addr.s_addr >> 24) & 0xFF));
    FWLOGI("[wsd] WSPrint conn from %s\n", ip);
    wspHandleConn(fd, ip);
    close(fd);
    sysMonFeed();
  }
}

void wsdPrintBegin() {
  const int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (fd < 0) { FWLOGE("[wsd] WSPrint socket failed\n"); return; }
  int yes = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  struct sockaddr_in a = {};
  a.sin_family = AF_INET;
  a.sin_port = htons(kWsdPrintPort);
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a)) < 0 || listen(fd, 3) < 0) {
    FWLOGE("[wsd] WSPrint bind %u failed errno=%d\n", (unsigned)kWsdPrintPort, errno);
    close(fd);
    return;
  }
  s_wspListener = fd;
  if (xTaskCreatePinnedToCore(wspListenerTask, "wsd-print", 10240, nullptr, 2, nullptr,
                              CORE_NET) != pdPASS) {
    FWLOGE("[wsd] WSPrint task failed\n");
  }
  FWLOGI("[wsd] WS-Print HTTP listening on TCP %u\n", (unsigned)kWsdPrintPort);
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
    outXml = buildPrinterElements(msgId, s.c_str());
    return true;
  }
  if (strstr(action, "CreatePrintJob") && !strstr(action, "Response")) {
    const uint32_t id = s_nextJobId++;
    s_job.id = id;
    s_job.state = kWsdJobPending;
    s_job.bytes = 0;
    s_job.docs = 0;
    s_job.name[0] = '\0';
    s_job.user[0] = '\0';
    extractTag(s.c_str(), "JobName", s_job.name, sizeof(s_job.name));
    extractTag(s.c_str(), "JobOriginatingUserName", s_job.user, sizeof(s_job.user));
    FWLOGI("[wsd] CreatePrintJob id=%lu name=[%s] user=[%s]\n",
           (unsigned long)id, s_job.name, s_job.user);
    outXml = buildCreateJobResponse(msgId, id);
    return true;
  }
  if (strstr(action, "GetActiveJobs") && !strstr(action, "Response")) {
    outXml = buildActiveJobsResponse(msgId);
    FWLOGI("[wsd] GetActiveJobs -> job=%lu state=%s bytes=%lu\n",
           (unsigned long)s_job.id, wsdJobStateToken(s_job.state),
           (unsigned long)s_job.bytes);
    return true;
  }
  if (strstr(action, "CancelJob") && !strstr(action, "Response")) {
    char jobId[24] = "";
    extractTag(s.c_str(), "JobId", jobId, sizeof(jobId));
    const uint32_t jid = (uint32_t)strtoul(jobId, nullptr, 10);
    if (s_job.id && (!jid || jid == s_job.id) && wsdJobActive(s_job.state)) {
      s_job.state = kWsdJobCanceled;
      FWLOGI("[wsd] CancelJob id=%lu\n", (unsigned long)s_job.id);
    }
    outXml = wsPrintEnvelope("CancelJobResponse", msgId, "<wprt:CancelJobResponse/>");
    return true;
  }
  if (strstr(action, "SetEventRate") && !strstr(action, "Response")) {
    // 请求体：<wprt:SetEventRateRequest><wprt:EventRate>N</wprt:EventRate>...
    // 规范范围 1..600 秒；越界或缺失时回落到默认 30 秒并照常确认，避免 WSDMON 重试。
    char rate[16] = "";
    extractTag(s.c_str(), "EventRate", rate, sizeof(rate));
    const long v = atol(rate);
    if (v >= 1 && v <= 600) s_eventRateSec = (uint16_t)v;
    FWLOGI("[wsd] SetEventRate req=%ld accepted=%d\n", v,
           (v >= 1 && v <= 600) ? 1 : 0);
    outXml = wsPrintEnvelope("SetEventRateResponse", msgId, "<wprt:SetEventRateResponse/>");
    return true;
  }
  return false;
}

void wsdBegin() {
  strlcpy(s_uuid, mdnsEndpointUuid(), sizeof(s_uuid));

  // hosted 打印服务用独立 EPR UUID：WSDAPI 要求 Hosted 服务不能与 host 共用端点
  strlcpy(s_svcUuid, s_uuid, sizeof(s_svcUuid));
  const size_t ulen = strlen(s_svcUuid);
  if (ulen == 36) {
    char &last = s_svcUuid[ulen - 1];     // 合法 UUID 十六进制末位 +1（F 回卷 0）
    last = (last == 'F') ? '0' : (last == '9') ? 'A' : (char)(last + 1);
  }

  // AppSequence 计数器：跨重启单调递增（见文件顶部说明）
  s_nvsReady = s_nvs.begin(kNvsWsd, false);
  uint32_t inst = s_nvsReady ? s_nvs.getUInt("inst", 0) : 0;
  if (inst < kInstBase || inst >= 0xFFFFFFFEUL) {
    inst = kInstBase + (esp_random() & 0x00FFFFFFUL);
  } else {
    ++inst;
  }
  s_instanceId = inst;
  uint32_t msg = s_nvsReady ? s_nvs.getUInt("msg", 0) : 0;
  if (msg < kMsgBase) msg = kMsgBase;
  s_msgNum = msg;
  if (s_nvsReady) {
    s_nvs.putUInt("inst", s_instanceId);
    s_nvs.putUInt("msg", s_msgNum);
  }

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
  wsdPrintBegin();
  FWLOGI("[wsd] WS-Discovery ready on UDP %u, uuid=%s, inst=%lu, msg=%lu\n",
         (unsigned)kWsdPort, s_uuid, (unsigned long)s_instanceId,
         (unsigned long)s_msgNum);
}
