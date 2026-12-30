#pragma once
#include <stdbool.h>

// 首次配网强制门户（Captive Portal）：
// 仅在「尚未设置管理员密码 + AP 已开启 + STA 未连上」时启用 UDP 53 应答，
// 把手机/电脑的所有 A 记录查询指向 AP 地址 192.168.4.1，连上热点即自动弹出配网页。
// 一旦连上 Wi-Fi 或设置了管理员密码立刻停止，绝不影响正常上网的 DNS。
void captivePortalBegin();
void captivePortalService();
