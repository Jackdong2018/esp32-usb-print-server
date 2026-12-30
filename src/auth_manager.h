#pragma once
#include <stdbool.h>
#include <stddef.h>

// Web 管理鉴权：salted SHA-256 密码 + 内存会话 Cookie。
// 打印服务（9100 / 631 / 161）不受影响，仍然匿名可用。
bool authBegin();                                   // 读 NVS；返回是否已配置密码
bool authConfigured();                              // false = 首次配网，强制设密码
bool authSetPassword(const char *pass);             // 设置/修改管理员密码并持久化
bool authCheckPassword(const char *pass);
bool authLogin(const char *pass, char *tokenOut, size_t cap);  // 成功输出会话 token
bool authVerifyToken(const char *token);
void authLogout(const char *token);
int  authFailuresLeft();                            // 锁定剩余秒数（0=未锁）
void authFactoryReset();                            // 清 NVS 与全部会话
