#pragma once
#include <stdint.h>
#include <stddef.h>

// ============================================================================
// 机型兼容表（quirks）
//
// 默认条目完全沿用 v1.5.1 的全局行为：未命中表项的机型零变化。
// 只有实测需要偏离通用 1284 Device ID 推导的机型才进表。
// 在 openDevice() 枚举成功后按 VID/PID 选中，供身份发布、传输、门卫共用。
// ============================================================================

enum DeviceClass : uint8_t {
  DEV_CLASS_A = 0,   // 标准 PDL，透传即通
  DEV_CLASS_B = 1,   // 需要机型 quirk 或双向状态通道
};

// 耗材估算口径（标准 USB Printer Class 不回报真实墨量/碳粉）：
//   NONE        = 仅统计作业数/页数/字节，不显示百分比
//   INK_CMYK    = 四色墨仓（墨仓式喷墨，如 L1110）
//   TONER_K     = 单色碳粉（黑白激光）
//   TONER_CMYK  = 四色碳粉（彩色激光）
enum SupplyKind : uint8_t {
  SUPPLY_NONE = 0,
  SUPPLY_INK_CMYK = 1,
  SUPPLY_TONER_K = 2,
  SUPPLY_TONER_CMYK = 3,
};

// 本地测试页打印语言：ESC/P2 与 PCL5 的最小控制子集兼容（ESC @ / ESC E / ESC F / FF）。
enum TestPdlKind : uint8_t {
  TESTPDL_ESC_PCL = 0,
  TESTPDL_PS = 1,       // 仅 PostScript 机型
};

struct DeviceQuirk {
  uint16_t vid;
  uint16_t pid;
  uint8_t  devClass;
  bool     tailUel;         // 作业结束是否追加 UEL
  bool     pdlGate;         // 是否启用打印语言签名门卫
  bool     pollPortStatus;  // 是否轮询 GET_PORT_STATUS
  bool     pdlOverride;     // 用 pdl 字段替换 1284 推导结果
  bool     pjlOverride;     // 覆盖 PJL 能力判定
  bool     pjl;             // 覆盖值
  bool     colorOverride;   // 覆盖彩色能力判定
  bool     color;           // 覆盖值
  bool     duplexOverride;  // 覆盖双面能力判定
  bool     duplex;          // 覆盖值
  uint16_t portPollMs;      // GET_PORT_STATUS 轮询周期
  uint32_t xferTimeoutMs;   // bulk OUT 超时
  const char *pdl;          // pdlOverride 时的 MIME 列表
  const char *label;        // 日志 / Web 显示
  uint8_t  supplyKind;      // 耗材估算口径（SUPPLY_*）
  uint32_t bytesPerPage;    // 该机型每页估算字节数
  uint16_t step[4];         // 每估算页各色递减（0.01% 单位，BK/C/M/Y）
  uint8_t  testPdl;         // 本地测试页语言（TESTPDL_*）
};

void              deviceQuirksSelect(uint16_t vid, uint16_t pid);
// 未命中 VID/PID 表时，按 IEEE 1284 Device ID 的 CMD/PDL 自动归类（身份读完后调用）
void              deviceQuirksAutoFromIdentity(const char *cmd, const char *pdl, bool color);
bool              deviceQuirksTableHit();
const DeviceQuirk &deviceQuirksCurrent();
const char        *deviceQuirksLabel();
bool              deviceQuirksTailUel();
bool              deviceQuirksPdlGate();
bool              deviceQuirksPollPortStatus();
uint16_t          deviceQuirksPortPollMs();
uint32_t          deviceQuirksXferTimeoutMs();
