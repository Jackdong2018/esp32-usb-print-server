#pragma once
#include <stdbool.h>

// Web 端一键测试页：板端生成 ESC/P2 文本页，走同一条作业泵送 USB。
void testPageBegin();
bool testPageRequest();     // 投递一次测试页请求；队列满/打印中返回 false
