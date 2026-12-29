#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PCL 自检页：把「灰阶填充到底是哪一环丢的」这件事变成看一眼纸就能回答。

原理：
    这页不经过任何驱动，字节由本脚本直接生成、直接走 9100 发给打印服务器，
    内容只有 5 条灰阶横条（100% / 50% / 25% / 12% / 6%）+ 一行文字，全部用
    **光栅位图**表示（和 Word 底纹被打印时是同一种数据形态）。
    于是：
      纸上有 5 条深浅递减的灰条  → 本机转发、打印机出浅灰都正常，问题在 PC 侧输出
      只有前两条 / 全都没有        → 打印机或本机在光栅这条路线上有问题
      连文字都没有                → 作业没进打印机（先看串口日志）

用法：
    python scripts/pcl_selftest.py 192.168.10.43
    python scripts/pcl_selftest.py 192.168.10.43 --save test.prn   # 只生成文件不打印
"""
import socket
import sys
import os

ESC = b"\x1b"
BAYER8 = [
    [0, 32, 8, 40, 2, 34, 10, 42],
    [48, 16, 56, 24, 50, 18, 58, 26],
    [12, 44, 4, 36, 14, 46, 6, 38],
    [60, 28, 52, 20, 62, 30, 54, 22],
    [3, 35, 11, 43, 1, 33, 9, 41],
    [51, 19, 59, 27, 49, 17, 57, 25],
    [15, 47, 7, 39, 13, 45, 5, 37],
    [63, 31, 55, 23, 61, 29, 53, 21],
]

BLOCK_W = 600          # 600 dpi 下 = 1 英寸宽
BLOCK_H = 50
LEVELS = [100, 50, 25, 12, 6]


_ROW_CACHE = {}


def pack_row(w: int, level: int, y: int, cell: int = 1) -> bytes:
    """把一行像素量化成 1bpp，1 = 上墨。

    cell=1：8x8 有序抖动，网点是 600dpi 单像素（42µm），最容易在激光显影里丢；
    cell=2 / 4：网点是 2x2 / 4x4 像素块（85µm / 169µm），接近真实打印机的粗网屏。
    同一灰阶在两种网点下的差别，正好用来判断"是机器出不了浅灰"还是"点太细"。
    """
    key = (w, level, y % (cell * 8), cell)
    hit = _ROW_CACHE.get(key)
    if hit is not None:
        return hit

    out = bytearray()
    if cell == 1:
        thr = level / 100.0
        for x0 in range(0, w, 8):
            byte = 0
            for b in range(8):
                x = x0 + b
                ink = 1 if x < w and thr > (BAYER8[y % 8][x % 8] + 0.5) / 64.0 else 0
                byte = (byte << 1) | ink
            out.append(byte)
    else:
        per_cell = cell * cell
        ink_target = int(round(level / 100.0 * per_cell))
        for x0 in range(0, w, 8):
            byte = 0
            for b in range(8):
                x = x0 + b
                if x >= w:
                    continue
                # 每个格子内按行优先顺序填 ink_target 个子像素，图案稳定可复现
                sub = (x % cell) + (y % cell) * cell
                ink = 1 if sub < ink_target else 0
                byte = (byte << 1) | ink
            out.append(byte)
    res = bytes(out)
    _ROW_CACHE[key] = res
    return res


def build_page() -> bytes:
    p = bytearray()
    p += ESC + b"E"                       # 复位
    p += ESC + b"&l0O"                    # 纵向
    p += ESC + b"&l0E"                    # 上边距 0
    p += ESC + b"*t600R"                  # 光栅分辨率 600dpi
    # 标题（矢量文字，用来确认作业确实到了打印机）
    p += ESC + b"(s1p14v0s0b3T"           # Courier 14pt
    p += ESC + b"*p300X" + ESC + b"*p600Y"
    p += b"PCL SELF TEST - gray steps: 100 / 50 / 25 / 12 / 6 %"
    p += b"\r\n"

    y_dec = 900                            # 距页首约 1.25 英寸（720 decipoint/英寸）
    for lv in LEVELS:
        p += ESC + b"*p600X"               # 左侧 0.83 英寸
        p += ("\x1b*p%dY" % y_dec).encode()
        p += ("\x1b*r%dS" % BLOCK_W).encode()
        p += ("\x1b*r%dT" % BLOCK_H).encode()
        p += ESC + b"*b0M"                 # 不压缩
        p += ESC + b"*r1A"                 # 开始光栅
        for y in range(BLOCK_H):
            row = pack_row(BLOCK_W, lv, y)
            p += ("\x1b*b%dW" % len(row)).encode() + row
        p += ESC + b"*rB"                  # 结束光栅
        y_dec += 260                       # 条间距 ≈ 0.36 英寸

    p += ESC + b"(s1p10v0s0b3T"
    p += ESC + b"*p300X" + ESC + b"*p3000Y"
    p += b"top=100%%  bottom=6%%  (dithered raster, no driver involved)"
    p += b"\x0c"                           # 换页
    return bytes(p)


def build_big_page(w=4800, h=1500, level=25) -> bytes:
    """整页大光栅（≈900KB，25% 灰），复现 Word 那种「几百 KB 底纹」的作业体量。

    用途：如果小光栅能打、这个大光栅丢块，就说明是大块数据在转发途中被吞了，
    而不是「打印机不认浅灰」。
    """
    p = bytearray()
    p += ESC + b"E" + ESC + b"&l0O" + ESC + b"&l0E" + ESC + b"*t600R"
    p += ESC + b"(s1p12v0s0b3T" + ESC + b"*p200X" + ESC + b"*p300Y"
    p += b"PCL SELF TEST - BIG RASTER 25%\r\n"
    p += ESC + b"*p200X" + ESC + b"*p500Y"
    p += ("\x1b*r%dS" % w).encode() + ("\x1b*r%dT" % h).encode()
    p += ESC + b"*b0M" + ESC + b"*r1A"
    for y in range(h):
        row = pack_row(w, level, y)
        p += ("\x1b*b%dW" % len(row)).encode() + row
    p += ESC + b"*rB" + b"\x0c"
    return bytes(p)


def build_coarse_page() -> bytes:
    """粗细网点对照页：同一批灰阶，用 2x2 与 4x4 像素块两种网点各打一行。

    判定逻辑：
      两行都出来      → 引擎正常，只是 600dpi 单像素点太细（Word 的浅灰就属于这一类）
      只有 4x4 那行   → 机器出灰能力偏弱（粉量/浓度），但粗网点还能救
      两行都缺        → 耗材或显影真的不行，换粉盒/调浓度
    """
    levels = [100, 50, 25, 12, 6]
    blk_w, blk_h = 500, 130
    p = bytearray()
    p += ESC + b"E" + ESC + b"&l0O" + ESC + b"&l0E" + ESC + b"*t600R"
    p += ESC + b"(s1p12v0s0b3T" + ESC + b"*p300X" + ESC + b"*p400Y"
    p += b"GRAY TEST: row1 = 2x2 dots (85um)  row2 = 4x4 dots (169um)\r\n"

    for row, (cell, y_dec) in enumerate(((2, 900), (4, 1700))):
        p += ESC + b"(s1p10v0s0b3T" + ESC + b"*p300X"
        p += ("\x1b*p%dY" % (y_dec - 160)).encode()
        p += ("cell %dx%d : 100 / 50 / 25 / 12 / 6 %%\r\n" % (cell, cell)).encode()
        for i, lv in enumerate(levels):
            p += ("\x1b*p%dX" % (400 + i * 1050)).encode()
            p += ("\x1b*p%dY" % y_dec).encode()
            p += ("\x1b*r%dS" % blk_w).encode() + ("\x1b*r%dT" % blk_h).encode()
            p += ESC + b"*b0M" + ESC + b"*r1A"
            for y in range(blk_h):
                row_bytes = pack_row(blk_w, lv, y, cell)
                p += ("\x1b*b%dW" % len(row_bytes)).encode() + row_bytes
            p += ESC + b"*rB"
        del row
    p += b"\x0c"
    return bytes(p)


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    host = sys.argv[1]
    big = "--big" in sys.argv
    coarse = "--coarse" in sys.argv
    if coarse:
        data = build_coarse_page()
        label = "粗细网点对照"
    elif big:
        data = build_big_page()
        label = "大光栅"
    else:
        data = build_page()
        label = "灰阶"
    print(f"{label}自检页：{len(data):,} 字节")

    if "--save" in sys.argv:
        path = sys.argv[sys.argv.index("--save") + 1]
        with open(path, "wb") as f:
            f.write(data)
        print(f"已保存到 {path}")
        return 0

    with socket.create_connection((host, 9100), timeout=10) as s:
        s.sendall(data)
    print(f"已发送到 {host}:9100 —— 去取纸，从上到下应是："
          f"纯黑 → 50% → 25% → 12% → 6%（越来越淡，最后一条可能几乎看不见）")
    print("注意：如果只有最上面一条黑，说明本机/打印机只能出深色，浅灰链路有问题。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
