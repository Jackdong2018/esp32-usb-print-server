## v1.5.5

### 修复：针式打印机打印时 USB 超时 / 作业反复重发

适用于富士通 DPK700 等针式/字符打印机（例：用爱普生 LQ-1600K 驱动）。此前会出现下面这种日志并反复重试：

```
[usb] USB 传输超时，复位端点（不重启）
[usb] USB 短包：已丢弃在飞数据并清端点，作业按失败处理
[crc] RAW9100 in=c61dda2a(41053 B) out=e35b2e85(28720 B) MISMATCH !!
```

原因：针式机靠机械走针，USB 缓冲小、bulk OUT 会长时间 NAK（实测约 3.5 KB/s）；原来 16 KB 一块 + 8 秒超时必然误判成「USB 卡死」。

- **自动识别慢速设备**：设备自报 `CMD` 为 `ESC/P`、`ESCP`、`XPP/XL`、`ZPL`、`TSPL`、`CPCL`、`EPL` 等字符/针式语言且不含 `PCL`/`PS`/`PDF`/`URF`/`PWG` 时，自动切换为 **4 KB 每块 / 45 秒超时**；页式打印机仍为 16 KB / 8 秒，行为不变。
- **修复超时恢复后的控制传输竞态**：`probeInEndpoint` 先清端点再重试、仍失败降为调试日志；`probePortStatus` 等周期轮询的控制传输结束再提交，探测期间禁止轮询抢用 EP0，不再刷 `ESP_ERR_INVALID_STATE` / `IN 探测提交失败`。
- 串口会出现一行确认：`[usb] 传输模式 -> 慢速设备（块 4096 B，单块超时 45000 ms）`。

### 新增：作业 CRC 遥测

`/api/status` 的 `last_job` 增加 `crc_in` / `crc_out` / `crc_in_bytes` / `crc_out_bytes` / `crc_match`：

- `crc_match=true`：本机逐字节透传，问题在驱动流或打印机侧；
- `crc_match=false`：本机两侧字节不一致（作业被中止时属正常，例如超时或断连）。

### 新增：诊断脚本

- `scripts/analyze_prn.py`：分析 `.prn` 打印流，判断底纹/底色是否被驱动发出去；
- `scripts/pcl_selftest.py`：不经过驱动的灰阶 / 大光栅自检页，用来验证转发链路和打印机出灰能力。

### 固件下载

| 文件 | 说明 |
|---|---|
| `esp32s3-usb-print-server-v1.5.5-release.bin` | 正式版整片镜像（含 bootloader/分区表），烧到 `0x0`，**推荐** |
| `esp32s3-usb-print-server-v1.5.5-debug.bin` | 调试版整片镜像（全量日志），烧到 `0x0` |
| `SHA256SUMS.txt` | 校验值 |

只升级 app（保留 Wi-Fi / 双面配置）：刷仓库里 `firmware/release/firmware.bin` 到 `0x10000`。

```bash
esptool.py --chip esp32s3 --port COM11 --baud 460800 write-flash 0x0 esp32s3-usb-print-server-v1.5.5-release.bin
```
