#pragma once
#include <stdbool.h>
#include <stdint.h>

// 耗材与用量估算（NVS 持久化）。
// 重要：EPSON L1110 等墨仓机型没有硬件墨量传感器，USB 标准打印类不回报墨量。
// 本模块只做「基于实际成功作业字节数的页数/墨量估算 + 用户手动校准」，
// 所有页面展示必须明确标注为估算值，不得冒充硬件读数。
struct SupplyInfo {
  uint32_t jobs;        // 成功作业数
  uint32_t pages;       // 累计估算页数
  uint64_t bytes;       // 累计成功写入 USB 的字节数
  uint16_t level[4];    // 0..10000（0.01% 单位），顺序 BK / C / M / Y
  bool     calibrated;  // 用户是否手动校准过基线
};

void supplyBegin();
void supplyOnJob(uint32_t jobBytes);                       // 每次成功作业结束后调用
void supplyGet(SupplyInfo &out);
bool supplySetLevels(uint8_t bk, uint8_t c, uint8_t m, uint8_t y);
void supplyRefill();                                       // 一键设为刚加满（仍需目视核对）
void supplyResetStats();                                   // 清零统计，不动墨量基线
