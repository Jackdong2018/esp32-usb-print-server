#include "device_quirks.h"
#include "config.h"

#include <Arduino.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

namespace {

bool containsCI(const char *hay, const char *needle) {
  if (!hay || !needle || !*needle) return false;
  const size_t n = strlen(needle);
  for (const char *p = hay; *p; ++p) {
    if (strncasecmp(p, needle, n) == 0) return true;
  }
  return false;
}

// 默认条目：与 v1.5.1 全局宏完全一致，未命中机型不受任何影响。
const DeviceQuirk kDefault = {
    0, 0, DEV_CLASS_A,
    JOB_TAIL_UEL ? true : false,
    PDL_SIGNATURE_GATE ? true : false,
    true,
    false, false, false,
    false, false,
    false, false,
    2000, USB_XFER_TIMEOUT_MS,
    nullptr, "Generic (默认)",
    SUPPLY_NONE, 60000, {0, 0, 0, 0}, TESTPDL_ESC_PCL
};

// 按 VID/PID 定制的机型表。只放实测确认需要偏离通用推导的机型。
const DeviceQuirk kTable[] = {
    // EPSON L1110 Series（USB 04B8:00A8，Epson ESC/P-R V4 Class Driver）
    // 1284 CMD = ESCPL2,BDC,D4,D4PX,ESCPR1,END4：通用映射不认 ESC/P-R，
    // 会误报 PDF/PS/PCL 并把 PJL 判为可用（导致 IPP 双面注入 PJL 污染作业）。
    // 另外 ESC/P-R 流末尾已自带作业结束序列，不再追加 9 字节 UEL；
    // CID:EpsonRGB 明确给出彩色能力，可覆盖保守的单色推定。
    {
        0x04B8, 0x00A8, DEV_CLASS_B,
        false,   // tailUel：关闭尾部 UEL 注入
        true,    // pdlGate：ESC/P-R 以 0x1B 开头，门卫可通过
        true,    // pollPortStatus
        true,    // pdlOverride
        true, false,  // pjlOverride, pjl=false：禁止 PJL 注入
        true, true,   // colorOverride, color=true：CID:EpsonRGB
        false, false, // duplexOverride
        2000, USB_XFER_TIMEOUT_MS,
        "application/octet-stream",
        "EPSON L1110 (ESC/P-R, B-class)",
        SUPPLY_INK_CMYK, 45000, {3, 2, 2, 2}, TESTPDL_ESC_PCL
    },
};

DeviceQuirk s_cur = kDefault;
bool s_tableHit = false;

}  // namespace

void deviceQuirksSelect(uint16_t vid, uint16_t pid) {
  s_tableHit = false;
  for (const auto &q : kTable) {
    if (q.vid == vid && q.pid == pid) {
      s_cur = q;
      s_tableHit = true;
      FWLOGI("[quirk] 命中机型表：%s VID:%04X PID:%04X class=%d "
             "tail_uel=%d pdl_gate=%d pjl=%d supply=%u\n",
             q.label, (unsigned)vid, (unsigned)pid, (int)q.devClass,
             (int)q.tailUel, (int)q.pdlGate, (int)q.pjl,
             (unsigned)q.supplyKind);
      return;
    }
  }
  s_cur = kDefault;
  FWLOGI("[quirk] 未命中机型表，使用默认策略 VID:%04X PID:%04X\n",
         (unsigned)vid, (unsigned)pid);
}

// 1284 Device ID 读完后调用：对未命中机型表的设备按 CMD/PDL 自动归类，
// 让「同类新设备」无需改代码也能得到合理的传输策略与耗材估算口径。
void deviceQuirksAutoFromIdentity(const char *cmd, const char *pdl, bool color) {
  if (s_tableHit) return;
  s_cur = kDefault;
  const char *c = cmd ? cmd : "";
  const char *p = pdl ? pdl : "";

  const bool esc = containsCI(c, "ESCPR1") || containsCI(c, "ESCPL2") ||
                   containsCI(c, "ESCP2")  || containsCI(c, "ESC/P");
  const bool pcl = containsCI(c, "PCL") || containsCI(p, "pcl");
  const bool psOnly = containsCI(p, "postscript") && !pcl &&
                      !containsCI(p, "octet-stream") && !containsCI(p, "pdf");

  if (esc) {
    s_cur.tailUel = false;
    s_cur.pdlOverride = true;
    s_cur.pjlOverride = true;
    s_cur.pjl = false;
    s_cur.pdl = "application/octet-stream";
    s_cur.supplyKind = SUPPLY_INK_CMYK;
    s_cur.bytesPerPage = 45000;
    const uint16_t st[4] = {3, 2, 2, 2};
    memcpy(s_cur.step, st, sizeof(st));
    s_cur.testPdl = TESTPDL_ESC_PCL;
    s_cur.label = "Auto: ESC/P 喷墨 (1284)";
  } else if (psOnly) {
    s_cur.supplyKind = color ? SUPPLY_TONER_CMYK : SUPPLY_TONER_K;
    s_cur.bytesPerPage = 60000;
    const uint16_t st[4] = {5, 3, 3, 3};
    memcpy(s_cur.step, st, sizeof(st));
    s_cur.testPdl = TESTPDL_PS;
    s_cur.label = "Auto: PostScript (1284)";
  } else if (pcl) {
    s_cur.supplyKind = color ? SUPPLY_TONER_CMYK : SUPPLY_TONER_K;
    s_cur.bytesPerPage = 60000;
    const uint16_t st[4] = {5, 3, 3, 3};
    memcpy(s_cur.step, st, sizeof(st));
    s_cur.testPdl = TESTPDL_ESC_PCL;
    s_cur.label = "Auto: PCL 激光 (1284)";
  } else {
    s_cur.supplyKind = SUPPLY_NONE;
    s_cur.testPdl = TESTPDL_ESC_PCL;
    s_cur.label = "Generic (默认)";
  }
  FWLOGI("[quirk] 1284 自动归类：%s supply=%u bpp=%lu test_pdl=%u\n",
         s_cur.label, (unsigned)s_cur.supplyKind,
         (unsigned long)s_cur.bytesPerPage, (unsigned)s_cur.testPdl);
}

bool              deviceQuirksTableHit()         { return s_tableHit; }
const DeviceQuirk &deviceQuirksCurrent()         { return s_cur; }
const char        *deviceQuirksLabel()           { return s_cur.label; }
bool              deviceQuirksTailUel()          { return s_cur.tailUel; }
bool              deviceQuirksPdlGate()          { return s_cur.pdlGate; }
bool              deviceQuirksPollPortStatus()   { return s_cur.pollPortStatus; }
uint16_t          deviceQuirksPortPollMs()       { return s_cur.portPollMs; }
uint32_t          deviceQuirksXferTimeoutMs()    { return s_cur.xferTimeoutMs; }
