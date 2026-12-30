#!/usr/bin/env bash
# 可复现构建：Arduino CLI 1.6.1 + esp32:esp32@3.3.10（国内可用 --config-file 指定镜像配置）
# 用法：bash scripts/build_arduino_cli.sh [arduino-cli 配置文件路径]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SKETCH="$ROOT/.build/PrintSrvQuirks"
OUT="$ROOT/out"
CFG=()
if [ $# -ge 1 ] && [ -n "$1" ]; then CFG=(--config-file "$1"); fi

mkdir -p "$SKETCH" "$OUT" "$ROOT/.build/cache"
cp "$ROOT"/src/* "$SKETCH"/

# 与 release-notes-product.md 中的板型选项保持一致，特别是 PSRAM=opi 与双 OTA 分区表
arduino-cli "${CFG[@]}" compile \
  --fqbn "esp32:esp32:esp32s3:USBMode=default,UploadMode=default,PartitionScheme=min_spiffs,FlashSize=16M,PSRAM=opi,DebugLevel=none" \
  --build-path "$ROOT/.build/cache" \
  --output-dir "$OUT" \
  "$SKETCH"

echo "构建完成：$OUT"
echo "刷入（首次）：esptool --chip esp32s3 write_flash 0x0 <bootloader> 0x8000 <partitions> 0x10000 <app>"
