#include "supply_monitor.h"
#include "device_quirks.h"
#include "log.h"

#include <Arduino.h>
#include <Preferences.h>
#include <freertos/FreeRTOS.h>

// 口径全部来自当前生效的机型 quirk（机型表 / 1284 自动归类），
// 例如 L1110 ESC/P-R：45 KB/页，黑 -0.03%/页，彩 -0.02%/页。
// 标准 USB Printer Class 不回报真实墨量/碳粉，所有百分比均为估算，
// 且仅当 quirk.supplyKind != SUPPLY_NONE 时才展示并允许手动校准。
namespace {
constexpr const char *kNvs = "printsrv-supply";
constexpr uint32_t kDefaultBytesPerPage = 60000UL;
constexpr uint16_t kFull = 10000;

Preferences s_nvs;
portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
SupplyInfo s_info = {};
bool s_ready = false;

void saveLevels() {
  if (!s_ready) return;
  s_nvs.putUShort("bk", s_info.level[0]);
  s_nvs.putUShort("c",  s_info.level[1]);
  s_nvs.putUShort("m",  s_info.level[2]);
  s_nvs.putUShort("y",  s_info.level[3]);
  s_nvs.putBool("cal", s_info.calibrated);
}

void saveStats() {
  if (!s_ready) return;
  s_nvs.putUInt("jobs",  s_info.jobs);
  s_nvs.putUInt("pages", s_info.pages);
  s_nvs.putULong64("bytes", s_info.bytes);
}
}  // namespace

void supplyBegin() {
  s_info = {};
  for (int i = 0; i < 4; ++i) s_info.level[i] = kFull;
  if (!s_nvs.begin(kNvs, false)) {
    FWLOGE("[supply] NVS 打开失败，仅内存运行\n");
    return;
  }
  s_info.jobs  = s_nvs.getUInt("jobs", 0);
  s_info.pages = s_nvs.getUInt("pages", 0);
  s_info.bytes = s_nvs.getULong64("bytes", 0);
  for (int i = 0; i < 4; ++i) {
    const uint16_t v = s_nvs.getUShort(i == 0 ? "bk" : (i == 1 ? "c" : (i == 2 ? "m" : "y")), kFull);
    s_info.level[i] = v <= kFull ? v : kFull;
  }
  s_info.calibrated = s_nvs.getBool("cal", false);
  s_ready = true;
  FWLOGI("[supply] jobs=%lu pages=%lu bk=%u.%u%% calibrated=%d\n",
         (unsigned long)s_info.jobs, (unsigned long)s_info.pages,
         (unsigned)(s_info.level[0] / 100), (unsigned)(s_info.level[0] % 100),
         (int)s_info.calibrated);
}

void supplyOnJob(uint32_t jobBytes) {
  const DeviceQuirk &q = deviceQuirksCurrent();
  const uint32_t bpp = q.bytesPerPage ? q.bytesPerPage : kDefaultBytesPerPage;
  uint32_t addPages = jobBytes / bpp;
  if (addPages == 0) addPages = 1;
  if (addPages > 1000) addPages = 1000;     // 单次作业上限，防止异常值把墨量一次清零

  portENTER_CRITICAL(&s_mux);
  ++s_info.jobs;
  s_info.bytes += jobBytes;
  s_info.pages += addPages;
  if (q.supplyKind != SUPPLY_NONE) {
    for (int i = 0; i < 4; ++i) {
      const uint32_t d = (uint32_t)addPages * q.step[i];
      s_info.level[i] = (s_info.level[i] > d) ? (uint16_t)(s_info.level[i] - d) : 0;
    }
  }
  portEXIT_CRITICAL(&s_mux);

  saveStats();
  if (q.supplyKind != SUPPLY_NONE) saveLevels();
}

void supplyGet(SupplyInfo &out) {
  portENTER_CRITICAL(&s_mux);
  out = s_info;
  portEXIT_CRITICAL(&s_mux);
}

bool supplySetLevels(uint8_t bk, uint8_t c, uint8_t m, uint8_t y) {
  if (deviceQuirksCurrent().supplyKind == SUPPLY_NONE) return false;
  const uint8_t v[4] = {bk, c, m, y};
  portENTER_CRITICAL(&s_mux);
  for (int i = 0; i < 4; ++i) s_info.level[i] = (uint16_t)v[i] * 100;
  s_info.calibrated = true;
  portEXIT_CRITICAL(&s_mux);
  saveLevels();
  return true;
}

void supplyRefill() { supplySetLevels(100, 100, 100, 100); }

void supplyResetStats() {
  portENTER_CRITICAL(&s_mux);
  s_info.jobs = 0;
  s_info.pages = 0;
  s_info.bytes = 0;
  portEXIT_CRITICAL(&s_mux);
  saveStats();
}
