#include "test_page.h"
#include "config.h"
#include "net_print.h"
#include "sysmon.h"
#include "usb_printer.h"
#include "wifi_manager.h"
#include "net_cfg.h"
#include "printer_identity.h"
#include "device_quirks.h"

#include <Arduino.h>
#include <stdio.h>
#include <string.h>

// ---------------------------------------------------------------------------
// 本地测试页：无需 Wi-Fi / 登录；Web、配网页、BOOT 短按均可触发。
// 按机型自动选择打印语言：
//   · ESC/P2 / PCL5 通用子集（ESC @ 复位、ESC E 粗体、ESC F 常规、FF 走纸）
//     —— 覆盖 EPSON 喷墨与绝大多数 PCL 激光；
//   · PostScript 最小文本页 —— 仅当 1284 ID 声明纯 PS 时使用。
// 内容全 ASCII，经 netPrintRunJob 走同一条 spool → USB 通路，
// 因此能同时验证 Web/按键、作业泵、背压和 Bulk OUT。
// ---------------------------------------------------------------------------
namespace {
char     g_page[2048];
size_t   g_len = 0;
size_t   g_pos = 0;
QueueHandle_t g_reqQ = nullptr;

#define ADDRAW(lit) addRaw(lit, sizeof(lit) - 1)

void addRaw(const char *s, size_t n) {
  if (g_len + n >= sizeof(g_page)) n = sizeof(g_page) - g_len - 1;
  memcpy(g_page + g_len, s, n);
  g_len += n;
}

void addLine(const char *s) {
  const size_t n = strlen(s);
  if (g_len + n + 2 >= sizeof(g_page)) return;
  memcpy(g_page + g_len, s, n);
  g_page[g_len + n] = '\r';
  g_page[g_len + n + 1] = '\n';
  g_len += n + 2;
}

void addPsText(const char *s) {
  // PostScript 字符串字面量：转义 \ ( )
  if (g_len + strlen(s) + 64 >= sizeof(g_page)) return;
  char buf[200];
  size_t k = 0;
  buf[k++] = '(';
  for (const char *p = s; *p && k < sizeof(buf) - 24; ++p) {
    if (*p == '\\' || *p == '(' || *p == ')') buf[k++] = '\\';
    buf[k++] = *p;
  }
  buf[k++] = ')';
  buf[k++] = ' ';
  buf[k++] = 's'; buf[k++] = 'h'; buf[k++] = 'o'; buf[k++] = 'w';
  buf[k++] = ' '; buf[k++] = '0'; buf[k++] = ' '; buf[k++] = '-';
  buf[k++] = '1'; buf[k++] = '6'; buf[k++] = ' '; buf[k++] = 'r';
  buf[k++] = 'm'; buf[k++] = 'o'; buf[k++] = 'v'; buf[k++] = 'e';
  buf[k++] = 't'; buf[k++] = 'o'; buf[k++] = '\n';
  buf[k] = '\0';
  addRaw(buf, k);
}

void buildPage() {
  const WifiStatus w = wifiManagerStatus();
  const UsbPrinterStatus u = usbPrinterStatus();
  static char lines[14][160];   // 2.2KB 放静态区，绝不能压在 4~6KB 的任务栈上
  int n = 0;

  snprintf(lines[n++], sizeof(lines[0]), "=== USB PRINT SERVER TEST PAGE ===");
  snprintf(lines[n++], sizeof(lines[0]), "----------------------------------------");
  snprintf(lines[n++], sizeof(lines[0]), "Firmware    : v%s", FW_VERSION);
  snprintf(lines[n++], sizeof(lines[0]), "Hostname    : %s.local", netCfgHostname());
  snprintf(lines[n++], sizeof(lines[0]), "IP Address  : %s", w.staIp[0] ? w.staIp : w.apIp);
  snprintf(lines[n++], sizeof(lines[0]), "Wi-Fi       : %s (%d dBm)%s", w.ssid, (int)w.rssi,
           w.staConnected ? "" : " [AP / NO WIFI]");
  snprintf(lines[n++], sizeof(lines[0]), "BSSID       : %s ch %u", w.bssid, (unsigned)w.channel);
  snprintf(lines[n++], sizeof(lines[0]), "USB Printer : %s %s", printerIdMake(), printerIdModel());
  snprintf(lines[n++], sizeof(lines[0]), "USB ID      : %04X:%04X  OUT 0x%02X",
           (unsigned)u.vid, (unsigned)u.pid, (unsigned)u.outEp);
  snprintf(lines[n++], sizeof(lines[0]), "Device Quirk: %s", deviceQuirksLabel());
  snprintf(lines[n++], sizeof(lines[0]), "Uptime      : %lu s / Boot #%lu",
           (unsigned long)(millis() / 1000), (unsigned long)sysMonBootCount());
  snprintf(lines[n++], sizeof(lines[0]), "----------------------------------------");
  snprintf(lines[n++], sizeof(lines[0]), "0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ");
  snprintf(lines[n++], sizeof(lines[0]), "abcdefghijklmnopqrstuvwxyz !@#$%^&*()");

  g_len = 0;
  if (deviceQuirksCurrent().testPdl == TESTPDL_PS) {
    ADDRAW("%!PS-Adobe-3.0\n%%BoundingBox: 0 0 595 842\n");
    ADDRAW("/Helvetica findfont 11 scalefont setfont\n");
    ADDRAW("54 780 moveto\n");
    for (int i = 0; i < n; ++i) addPsText(lines[i]);
    addPsText("OK: PostScript test page sent via RAW spool");
    ADDRAW("showpage\n");
  } else {
    // ESC @ 初始化 + ESC E 粗体标题 + ESC F 恢复常规；PCL5 同样识别这组控制码
    addRaw("\x1B@\x1BE", 4);
    addLine(lines[0]);
    addRaw("\x1BF", 2);
    for (int i = 1; i < n; ++i) addLine(lines[i]);
    addLine("OK: ESC/P2-PCL test page sent via RAW spool");
    // FF 走纸结束本页；尾部 UEL 由作业泵按 quirk 决定，绝不重复硬塞
    if (g_len < sizeof(g_page)) g_page[g_len++] = 0x0C;
  }
  g_pos = 0;
  FWLOGI("[test] 生成测试页 %u 字节 pdl=%s\n", (unsigned)g_len,
         deviceQuirksCurrent().testPdl == TESTPDL_PS ? "PS" : "ESC/P2-PCL");
}

int pageRead(void *, uint8_t *buf, size_t max) {
  if (g_pos >= g_len) return 0;
  const size_t n = (g_len - g_pos < max) ? (g_len - g_pos) : max;
  memcpy(buf, g_page + g_pos, n);
  g_pos += n;
  return (int)n;
}

void testTask(void *) {
  sysMonTaskRegister();
  for (;;) {
    sysMonFeed();
    uint8_t req = 0;
    if (xQueueReceive(g_reqQ, &req, pdMS_TO_TICKS(500)) != pdTRUE) continue;
    if (netPrintBusy() || !usbPrinterReady() || usbPrinterPaperEmpty()) {
      FWLOGE_LN("[test] 打印机忙/缺纸/未就绪，跳过测试页");
      continue;
    }
    buildPage();
    netPrintSetJobSource("LOCAL");
    const bool ok = netPrintRunJob(pageRead, nullptr, "TESTPG");
    FWLOGI("[test] 测试页作业：%s\n", ok ? "ok" : "aborted");
    sysMonFeed();
  }
}
}  // namespace

void testPageBegin() {
  g_reqQ = xQueueCreate(1, sizeof(uint8_t));
  if (!g_reqQ) { sysMonRequestRestart("test queue failed"); return; }
  if (xTaskCreatePinnedToCore(testTask, "testpage", 6144, nullptr, 2, nullptr,
                              CORE_NET) != pdPASS) {
    sysMonRequestRestart("test task failed");
  }
}

bool testPageRequest() {
  if (!g_reqQ || netPrintBusy()) return false;
  uint8_t req = 1;
  return xQueueSend(g_reqQ, &req, 0) == pdTRUE;
}
