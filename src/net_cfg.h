#pragma once
#include <stdbool.h>
#include <stddef.h>

// 产品化网络配置：静态 IP + 自定义 .local 主机名 + LED 模式。
// 全部保存在独立 NVS 命名空间，恢复出厂时整体清除，打印配置不受影响。
void netCfgBegin();
const char *netCfgHostname();                       // 不含 .local，默认 FW_HOSTNAME
bool netCfgSetHostname(const char *host);           // 合法化并持久化，返回是否成功
bool netCfgStaticEnabled();
void netCfgStaticGet(char ip[16], char mask[16], char gw[16], char dns[16]);
bool netCfgSetStatic(bool on, const char *ip, const char *mask,
                     const char *gw, const char *dns);
void netCfgApplyWifi();                             // 在 Wi-Fi 连接前调用，生效静态地址
int  netCfgLedMode();                               // 0=关 1=普通GPIO 2=WS2812
void netCfgSetLedMode(int mode);
void netCfgFactoryReset();                          // 清本模块 NVS 与内存状态
