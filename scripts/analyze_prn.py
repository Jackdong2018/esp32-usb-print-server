#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""分析打印流文件（.prn / .pcl / .ps / .pdf），判断「底纹/底色」到底有没有被驱动发出来。

用法：
    python scripts/analyze_prn.py page.prn
    python scripts/analyze_prn.py off.prn on.prn      # 两份对比（关/开「打印背景色和图像」）

为什么要这么判：
    固件是纯透传，纸面上少了底纹，只可能是「发出去的字节里就没有」或「打印机自己省掉了」。
    PCL5 里底色只能是**填充指令 / 光栅图像**画出来的，文字本身不带底色；
    所以看光栅数据量和填充指令数，就知道 Word+驱动有没有把底纹发出来。
"""
import sys
import os
import re

ESC = 0x1B


def sniff(b: bytes) -> str:
    head = b[:2048]
    if head.startswith(b"%PDF"):
        return "PDF"
    if head[:4] == b"%!PS":
        return "PostScript"
    if b") HP-PCL XL" in head or b" HP-PCL XL" in head:
        return "PCL XL (PCL6)"
    if head.lstrip(b"\x00")[:2] == bytes([ESC, ord("E")]):
        return "PCL5"
    if b"\x1bE" in head:
        return "PCL5(未在文件头)"
    return "未知/二进制"


def analyze_pcl5(b: bytes) -> dict:
    """统计 PCL5 的页数、光栅数据量、填充指令数。

    注意：光栅数据里也可能出现 0x0C，必须跳过去再数换页，否则页数会虚高。
    """
    pages = 0
    raster = 0                        # *b#W / *b#V 传送的字节数
    fills = 0                         # *c#A / *v#W 之类的填充
    shade = 0                         # *v#T 选择 shading 图案（底纹常用）
    i, n = 0, len(b)
    while i < n:
        if b[i] == 0x0C:              # FF = 换页
            pages += 1
            i += 1
            continue
        if b[i] != ESC:
            i += 1
            continue
        m = re.match(rb"\x1b\*(b|c|v|r|t|p)([-+]?\d*)([A-Za-z])", b[i:i + 32])
        if not m:
            i += 2
            continue
        grp, num, cmd = m.group(1), m.group(2), m.group(3)
        off = i + m.end()
        val = int(num) if num not in (b"", b"+", b"-") else 0
        if grp == b"b" and cmd in (b"W", b"V"):
            raster += val
            i = off + val             # 跳过整段光栅
            continue
        elif grp == b"c" and cmd == b"A":        # 填充矩形（矢量底色常见）
            fills += 1
        elif grp == b"v" and cmd == b"W":        # 填充多边形
            fills += 1
        elif grp == b"v" and cmd == b"T":        # 选 shading 图案 = 灰度底纹
            shade += 1
        i = off
    return {"pages": pages, "raster": raster, "fills": fills, "shade": shade}


def analyze_pclx(b: bytes) -> dict:
    """PCL XL 只能做粗统计（二进制标签流，逐条解析不划算）。"""
    # 0x43 = BeginPage，出现在标签位置；数量与真实页数基本一致
    pages = b.count(bytes([0x43]))
    # 找嵌入的光栅数据特征：PCL XL 的 ReadImage 之前会有大段非 ASCII 数据
    printable = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    return {"pages": pages, "raster": len(b) - printable, "fills": -1, "shade": -1,
            "note": "PCL XL：页数为 0x43 粗估，光栅量按“非可打印字节”估算"}


def report(path: str) -> dict:
    with open(path, "rb") as f:
        b = f.read()
    lang = sniff(b)
    print(f"\n=== {os.path.basename(path)} ===")
    print(f"大小     : {len(b):,} 字节")
    print(f"语言     : {lang}")

    info = {}
    if lang.startswith("PCL5"):
        info = analyze_pcl5(b)
        print(f"页数     : {info['pages']}")
        print(f"光栅数据 : {info['raster']:,} 字节（底色只能来自这里）")
        print(f"填充指令 : {info['fills']} 处（*c#A 矩形 / *v#W 多边形）")
        print(f"底纹图案 : {info['shade']} 处（*v#T shading）")
    elif lang.startswith("PCL XL"):
        info = analyze_pclx(b)
        print(f"页数     : {info['pages']}（粗估）")
        print(f"非文本量 : {info['raster']:,} 字节")
        print(f"说明     : {info['note']}")
    elif lang == "PDF":
        print("这是 PDF，不是打印流：Word 的底纹是否保留，直接看这个 PDF 的显示即可。")
    else:
        print("无法识别的格式，把文件发我看一下。")

    print(f"平均每页 : {len(b) / max(1, info.get('pages') or 1):,.0f} 字节")
    return {"path": path, "size": len(b), **info}


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    rs = [report(p) for p in sys.argv[1:]]

    if len(rs) == 2:
        a, b = rs
        print("\n=== 对比 ===")
        d = b["size"] - a["size"]
        print(f"字节差   : {d:+,} ({d / max(1, a['size']) * 100:+.1f}%)")
        if b.get("pages") and a.get("pages"):
            print(f"每页差   : {d / max(1, b['pages']):+,.0f} 字节/页")
        if d > 5000:
            print("判定     : 两份差异明显 —— 后者确实多发了内容（大概率是底纹光栅）。")
            print("           说明「打印背景色和图像」开关有效，纸面差异来自 Word 侧。")
        elif abs(d) < 2000:
            print("判定     : 两份几乎一样 —— Word 侧开关没改变输出，底纹是在驱动/机器侧丢的。")
        else:
            print("判定     : 差异不大，建议把两份都发我，按指令逐条比对。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
