# 产品化分支发布说明（v1.5.5-product）

本分支基于 [forchen86/esp32-usb-print-server](https://github.com/forchen86/esp32-usb-print-server)
v1.5.1（MIT License，Copyright (c) 2026 forchen86）二次开发，并于 2026-12-31 合并吸收上游
v1.5.5，目标是把 ESP32-S3 USB 打印服务器做成可批量适配多机型的「傻瓜式」产品。上游
LICENSE 与 THIRD-PARTY-NOTICES.md 一并保留。

## 编译配置（务必一致，否则固件行为不同）

最终固件用 Arduino CLI 1.6.1 + esp32:esp32@3.3.10 编译，板型选项：

```
esp32:esp32:esp32s3:USBMode=default,UploadMode=default,PartitionScheme=min_spiffs,FlashSize=16M,PSRAM=opi,DebugLevel=none
```

关键点：

- `PSRAM=opi`：ESP32-S3 N16R8 的 8MB OPI PSRAM 必须启用。若用不带 PSRAM 选项的
  板型（如 `esp32s3usbotg`），Wi-Fi/LwIP 会挤爆 327KB 内部 RAM 并反复重启。
- `PartitionScheme=min_spiffs`：两个 1.9MB app 槽，WebOTA 才有备用分区。
- `FlashSize=16M`：与 N16R8 的 16MB Flash 一致。
- `src/config.h` 里 `BOOT_PIN=0`、`STATUS_LED_PIN=48`、`HAS_NEOPIXEL=0`、
  `FW_VERSION="1.5.5-product"`。

可复现构建脚本：`scripts/build_arduino_cli.sh`。PlatformIO 用户也可直接用
`platformio.ini`（`board = esp32-s3-devkitc1-n16r8`，已启用 OPI PSRAM），但需自行
确认分区表为双 OTA 槽。

## 固件文件

位于 `firmware/release/`，校验值见 `SHA256SUMS-product.txt`：

| 文件 | 用途 |
| --- | --- |
| `PrintSrvQuirks-v1.5.5-product.bin` | app 镜像，1,162,336 B，刷 `0x10000` |
| `PrintSrvQuirks-v1.5.5-product.bootloader.bin` | bootloader，19,984 B，刷 `0x0` |
| `PrintSrvQuirks-v1.5.5-product.partitions.bin` | 双 OTA 分区表，3,072 B，刷 `0x8000` |

首次刷入或换过分区表时三个都要刷；后续 OTA/升级只需 app 镜像。
若要把固件作为 GitHub Release 附件发布，可在本地执行
`powershell -ExecutionPolicy Bypass -File scripts\publish_release_fork.ps1 -Token <PAT>`。

```
esptool.exe --chip esp32s3 --port COM3 --baud 460800 write_flash ^
  0x0 PrintSrvQuirks-v1.5.5-product.bootloader.bin ^
  0x8000 PrintSrvQuirks-v1.5.5-product.partitions.bin ^
  0x10000 PrintSrvQuirks-v1.5.5-product.bin
```

只升级 app 时只写 `0x10000 PrintSrvQuirks-v1.5.5-product.bin`，NVS 里的 Wi-Fi 与配置保留。

SHA-256：

```
57a061ffcf527eb5cad955ee4c9d18f8cfdea89f46bea1fd7b455c1445a4fe00  PrintSrvQuirks-v1.5.5-product.bin
b41be55ae9a52aeeb21645c51b86c14027f84c2c91bf67bee6aa0e1b15d18e8b  PrintSrvQuirks-v1.5.5-product.bootloader.bin
0a8b5720e7b77ff11f1462458c3a509dee79224e5279898f26d6a2e3ae0517b7  PrintSrvQuirks-v1.5.5-product.partitions.bin
```

## 上游 v1.5.5 同步说明

- 合并对象：`upstream/main` @ `d466b45`（含 tag `v1.5.5` @ `fdf6811`），合并提交 `d02b078`。
- 吸收内容：
  - 慢速设备（针式/字符机）动态传输参数：`usbPrinterSetSlowMode()` 按机型切换
    4KB 块 / 45s 超时（常规 16KB / 8s），并通过 `usbPrinterTimeoutMs()` / `usbPrinterChunkMax()` 使用；
  - 超时复位后 EP0 控制传输竞态修复（`s_ctrlProbe` 守卫，`probeInEndpoint` / `probePortStatus` 重试）；
  - 最近作业 CRC 结果（`crcIn/crcOut/crcMatch`）经 `/api/status` 暴露到网页；
  - 新增 `scripts/analyze_prn.py`、`scripts/pcl_selftest.py` 与 `release-notes-v1.5.5.md`。
- 冲突处理（3 处，均保留两边能力）：
  1. `net_print.cpp`：`printer_identity.h` 与 `device_quirks.h` 两个 include 并存；
  2. `usb_printer.cpp::servicePortStatus()`：叠加上游 `s_ctrlProbe` EP0 守卫 + 产品分支
     `deviceQuirksPollPortStatus()` / `deviceQuirksPortPollMs()`（默认 quirk 2000ms，保持原节奏）；
  3. `usb_printer.cpp::waitSlot()`：采用上游 `s_xferTimeoutMs`，并让 `usbPrinterSetSlowMode()`
     融合 `deviceQuirksXferTimeoutMs()`（只放宽、不缩短，避免 quirk 架空 45s 慢速超时）。

## 本分支包含的功能

- **机型自适应**：`device_quirks` 机型表 + 按 IEEE 1284 Device ID 自动归类
  （ESC/P 喷墨、PostScript、PCL 激光），分别决定 UEL/PJL、PDL 门卫、测试页语言与
  耗材估算口径；未命中机型沿用通用策略。
- **Wi-Fi**：全信道扫描 + 按信号排序 + RSSI 门槛、BSSID 锁定、弱信号软漫游、
  断线指数退避重连。
- **傻瓜式配网**：连上开放热点自动弹配网页（UDP 53 DNS 劫持 + 系统探测 302）、
  首次配网强制设置 ≥8 位管理员密码、Wi-Fi 密码留空沿用已存凭据。
- **免配网测试页**：配网页「不配网先打印测试页」按钮，或短按 BOOT（<1.5s），
  无需 Wi-Fi/登录；长按 BOOT 5s 恢复出厂，并有串口 DTR/RTS 防误触保护。
- **管理功能**：Web 鉴权（salted SHA-256 + HttpOnly Cookie）、WebOTA、静态 IP /
  `.local` 主机名 / mDNS 主动 announce、状态 LED、Web 测试页。
- **耗材与用量**：累计作业/页数/字节 + CMYK 估算进度条，手动目视校准、
  「刚加满墨」重置、清零统计；明确标注为估算值而非硬件读数。
- **Windows 自动发现与 WSD 打印**：WS-Discovery（UDP 3702，InstanceId/MessageNumber
  跨重启单调递增持久化）+ DPWS 元数据（Hosted 打印服务地址指向 `:8080`、合法
  PnP-X `HardwareId`/`CompatibleId`/`DeviceCategory`）+ WS-Eventing Subscribe/Renew/
  Unsubscribe + WS-Print `GetPrinterElements` / `CreatePrintJob` / `SendDocument`
  （MTOM multipart/related 边收边送 USB 打印）/ `CancelJob` / `GetActiveJobs`（Pending/
  Processing 作业摘要）/ `SetEventRate`（1..600 秒）。Windows 11「添加设备」
  中点选 EPSON L1110 Series 即可直接打印，无需再改 RAW 9100 端口；RAW 9100 / IPP 631
  通路保持不变。
- **UX**：内联 SVG 打印机插画、渐变卡片、移动端适配、手机打印说明。

## 实机验证（EPSON L1110，VID 04B8:00A8）

- v1.5.1 产品版：大作业 `RAW9100 1,283,829 B / 14,975 ms ok`、`errors=0`；测试页 6 次
  连续 `CRC MATCH`、20 秒观察零重启零 PANIC；强制门户 DNS 答 `192.168.4.1`、
  门户探测 302、`/api/scan` 返回同 SSID 三节点、首次配网门禁 403。
- 修复的两处稳定性问题：① PSRAM 未启用导致内部堆耗尽与 20s 重启循环；
  ② `test_page` 任务栈溢出导致 `xTaskRemoveFromEventList` PANIC。
- v1.5.5-product 合并后（COM3 `0x10000`，boot #168）：启动横幅 `USB Print Server
  v1.5.5-product`、PSRAM left 8,114,436 B、quirk 命中 L1110、WSD ready、Wi-Fi connected
  `192.168.0.125` RSSI -29、`/api/status` 401（鉴权生效）、配置保留；用户确认 RAW 9100
  打印正常。
- WSD 打印修复后（COM3 `0x10000`，同一 NVS 保留）：
  - Windows 11 扫描并添加 `EPSON L1110 Series`（`Epson ESC/P-R V4 Class Driver`，
    WSD 端口）成功；
  - 实机打印流程：`WSPrint :8080` 收到 `Subscribe`（eventing 200）、`GetPrinterElements`
    （200, 830 B）、`CreatePrintJob`（200, JobId=1）、`SendDocument`
    （`multipart/related`，SOAP part 1180 B + `application/octet-stream` 文档 part，
    `LastDocument=true`）→ `netPrintRunJob("WSD")` → `[crc] WSD in=dfe256b8(12752 B)
    out=dfe256b8(12752 B) MATCH`，Windows 打印队列作业状态 `Complete`；
  - 过程中 `sysMonFeed()` 误用于未注册任务产生的 `task_wdt ... task not found`
    日志已通过 `sysMonTaskRegister()` 修正，最终版复测 0 条 WDT 报错。
  - **用户已确认**：`WSD test page` 与 Windows 测试页纸面内容、位置、字体均正常。
- WSD 补齐 `GetActiveJobs` / `SetEventRate` 后（COM3 `0x10000`，Release 最终版，
  app 1,162,336 B，SHA-256 `57a061ff...5a4fe00`）：
  - Windows 11 完整打印流程实测：`GetActiveJobs` → 200（空 `ActiveJobs`）、
    `SetEventRate`（req=7）→ 200、`Subscribe` → 200、`GetPrinterElements` → 200、
    `CreatePrintJob`（id=1，name=`document`，user=`jkd`）→ 200、`SendDocument`
    （12,752 B，`[crc] WSD in=4b3856b5 out=4b3856b5 MATCH`，42 ms）→ 200；
    作业结束 14 s 后 Windows 再查 `GetActiveJobs`（job=1 state=Completed bytes=12752）
    → 200 空列表；Windows 队列作业 `Complete, Retained`；
    日志中再无 `unsupported action`，无 `task_wdt` 报错。
  - 状态机补测：`CreatePrintJob` 后 `GetActiveJobs` 返回 `Pending / JobIncoming` 摘要，
    `CancelJob` 后返回空列表；`SetEventRate` 越界值回落默认 30 秒并正常应答。

## 已知边界

- 只有 EPSON L1110 做过端到端实机验证；其它机型是按 1284 字段自动降级，接入后
  建议先打一张测试页并核对驱动。
- L1110 为墨仓式，无硬件墨量传感器，WebUI 的墨量为用量估算，需目视校准。
- 手机原生 AirPrint/Mopria 直连仍不支持 ESC/P-R，需要 Linux CUPS 渲染桥
  （参考工作区 `tools/setup_airprint_bridge.sh`）；Android 可用 PrinterShare 直发 9100。
- 上游 v1.5.5 已吸收完成，本产品分支相对 `upstream/main` 无落后；后续同步上游时
  仍可能需要处理 `config.h`、`net_print.cpp`、`printer_identity.cpp`、`usb_printer.cpp`、
  `web_ui.cpp` 的重叠改动。
