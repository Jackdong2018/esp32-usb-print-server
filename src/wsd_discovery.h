#pragma once
#include <stddef.h>
#include "Arduino.h"

// WS-Discovery (UDP 3702) + DPWS/PnP-X 元数据（HTTP 80）
// 目的：让 Windows「添加打印机 / 网络发现」能自动列出本机，
// 打印通路仍以 RAW 9100 + 原厂驱动为准。
void        wsdBegin();
const char *wsdEndpointUuid();                       // 纯 UUID（不含 urn:uuid:），与 mDNS 共用

// 供 Web 层处理 HTTP POST 到 XAddrs 的 SOAP 请求
bool        wsdHandleSoap(const char *body, size_t len, String &outXml);
