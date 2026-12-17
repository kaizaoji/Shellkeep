#!/usr/bin/env python3
"""agy-keep 品牌文件包生成脚本：从同一份图形定义产出 brand/ 下全部 SVG / PNG / ICO / ICNS。

为什么用脚本而不是手工导出：寄居蟹图形在主图形、横版、App 图标、网页图标里反复出现，
集中定义后改一处即可全套同步，避免各尺寸之间出现细微不一致。

依赖：Python 3 标准库；SVG 渲染用 logo-design 技能自带的 render_png.py（后端 Chrome）；
macOS 系统自带 iconutil 生成 .icns。16/32px 网页图标与菜单栏图标是按像素网格手工绘制的
独立 SVG（web/favicon-16.svg、web/favicon-32.svg、menubar/*.svg），本脚本只负责渲染它们。

用法：python3 brand/build_brand.py
"""

from __future__ import annotations

import json
import pathlib
import shutil
import struct
import subprocess
import sys
import zlib

BRAND = pathlib.Path(__file__).resolve().parent
RENDER = pathlib.Path.home() / ".claude/skills/logo-design/scripts/render_png.py"

AURORA_BG_TOP = "#0B1A36"
AURORA_BG_MID = "#132B54"
AURORA_BG_END = "#221F56"
AURORA_CYAN = "#5CF2E8"
AURORA_BLUE = "#53A8FF"
AURORA_VIOLET = "#8B6CFF"
NAVY = "#11284B"
CREAM = "#F5FAFF"
TILE = "#0E2042"
UI_LIGHT = "#5EEAD4"  # 界面内变体：极光薄荷→晴蓝蟹身
UI_DEEP = "#2563EB"   # 界面内变体：极光蓝→紫罗兰终端壳

# 寄居蟹身体（不含瞳孔），256 坐标系
CRAB = """<rect x="70" y="176" width="18" height="44" rx="9"/>
    <rect x="100" y="180" width="18" height="40" rx="9"/>
    <rect x="48" y="124" width="124" height="66" rx="33"/>
    <rect x="66" y="92" width="14" height="44" rx="7"/>
    <rect x="96" y="86" width="14" height="48" rx="7"/>
    <rect x="44" y="140" width="30" height="18" rx="9"/>
    <path d="M14.7 129.2 A22 30 0 1 1 14.7 144.8 L32 137 Z"/>"""
# 两只眼球：彩色版瞳孔另画；单色版用 evenodd 把瞳孔挖成真正的洞
EYES_SOLID = '<circle cx="73" cy="88" r="17"/>\n    <circle cx="103" cy="82" r="17"/>'
EYES_HOLED = ('<path fill-rule="evenodd" d="M73 71 A17 17 0 1 1 72.99 71 Z M70 81.5 A6.5 6.5 0 1 0 70.01 81.5 Z"/>\n'
              '    <path fill-rule="evenodd" d="M103 65 A17 17 0 1 1 102.99 65 Z M100 75.5 A6.5 6.5 0 1 0 100.01 75.5 Z"/>')
WINDOW_RING = ("M146 44 H210 A30 30 0 0 1 240 74 V154 A30 30 0 0 1 210 184 H146 A30 30 0 0 1 116 154 V74 "
               "A30 30 0 0 1 146 44 Z M150 64 A16 16 0 0 0 134 80 V148 A16 16 0 0 0 150 164 H206 "
               "A16 16 0 0 0 222 148 V80 A16 16 0 0 0 206 64 Z")

# 手工构造的几何字标（圆半径 48 + 竖笔，统一 18 粗），连字符单独着色
WORDMARK_PATHS = """<circle cx="348" cy="140" r="48"/><path d="M396 92 V188"/>
    <circle cx="476" cy="140" r="48"/><path d="M524 92 V196 A40 40 0 0 1 484 236 H462"/>
    <path d="M552 92 V140 A48 48 0 0 0 648 140 M648 92 V196 A40 40 0 0 1 608 236 H586"/>
    <path d="M740 44 V188 M796 92 L740 148 M762 126 L824 188"/>
    <path d="M852 140 H948 A48 48 0 1 0 934 174"/>
    <path d="M980 140 H1076 A48 48 0 1 0 1062 174"/>
    <circle cx="1152" cy="140" r="48"/><path d="M1104 92 V236"/>"""


def color_art(mode: str = "aurora") -> str:
    """方案 A · 极光液态寄居蟹：液态玻璃终端壳 + 极光渐变蟹身 + 发光 >_ 提示符。"""
    if mode == "ui":
        return f"""<defs>
    <linearGradient id="skShellUi" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#38BDF8"/>
      <stop offset="55%" stop-color="#2563EB"/>
      <stop offset="100%" stop-color="#7C3AED"/>
    </linearGradient>
    <linearGradient id="skCrabUi" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#5EEAD4"/>
      <stop offset="100%" stop-color="#60A5FA"/>
    </linearGradient>
    <linearGradient id="skGlassUi" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.34"/>
      <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0.03"/>
    </linearGradient>
  </defs>
  <g fill="url(#skCrabUi)">
    {CRAB}
    {EYES_SOLID}
  </g>
  <circle cx="70" cy="88" r="6.5" fill="#0F254A"/>
  <circle cx="100" cy="82" r="6.5" fill="#0F254A"/>
  <circle cx="67.5" cy="85.5" r="2.2" fill="#E6FFFF"/>
  <circle cx="97.5" cy="79.5" r="2.2" fill="#E6FFFF"/>
  <rect x="116" y="42" width="124" height="144" rx="32" fill="url(#skShellUi)"/>
  <rect x="118" y="44" width="120" height="68" rx="30" fill="url(#skGlassUi)"/>
  <rect x="117" y="43" width="122" height="142" rx="31" fill="none" stroke="#E8FBFF" stroke-opacity="0.45" stroke-width="2.5"/>
  <path d="M148 96 L172 114 L148 132" fill="none" stroke="#FFFFFF" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/>
  <rect x="184" y="124" width="30" height="12" rx="6" fill="#A5F3FC"/>"""
    return f"""<defs>
    <linearGradient id="skShellA" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#7EF9F0" stop-opacity="0.96"/>
      <stop offset="48%" stop-color="#53A8FF" stop-opacity="0.94"/>
      <stop offset="100%" stop-color="#8B6CFF" stop-opacity="0.98"/>
    </linearGradient>
    <linearGradient id="skCrabA" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#B6FFF7"/>
      <stop offset="55%" stop-color="#7CD4FF"/>
      <stop offset="100%" stop-color="#8DA6FF"/>
    </linearGradient>
    <linearGradient id="skGlassA" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.42"/>
      <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0.04"/>
    </linearGradient>
  </defs>
  <g fill="url(#skCrabA)">
    {CRAB}
    {EYES_SOLID}
  </g>
  <circle cx="70" cy="88" r="6.5" fill="#0D2246"/>
  <circle cx="100" cy="82" r="6.5" fill="#0D2246"/>
  <circle cx="67.5" cy="85.5" r="2.3" fill="#E6FFFF"/>
  <circle cx="97.5" cy="79.5" r="2.3" fill="#E6FFFF"/>
  <rect x="116" y="42" width="124" height="144" rx="32" fill="url(#skShellA)"/>
  <rect x="118" y="44" width="120" height="68" rx="30" fill="url(#skGlassA)"/>
  <rect x="117" y="43" width="122" height="142" rx="31" fill="none" stroke="#E8FBFF" stroke-opacity="0.58" stroke-width="2.5"/>
  <path d="M148 96 L172 114 L148 132" fill="none" stroke="#082042" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/>
  <rect x="184" y="124" width="30" height="12" rx="6" fill="#FFFFFF"/>"""


def mono_art(ink: str) -> str:
    return f"""<g fill="{ink}">
    {CRAB}
    {EYES_HOLED}
    <path fill-rule="evenodd" d="{WINDOW_RING}"/>
    <rect x="167" y="96" width="22" height="38" rx="6"/>
  </g>"""


def wordmark(ink: str, hyphen: str) -> str:
    return f"""<g fill="none" stroke="{ink}" stroke-width="18" stroke-linecap="round" stroke-linejoin="round">
    {WORDMARK_PATHS}
  </g>
  <path d="M678 140 H710" stroke="{hyphen}" stroke-width="18" stroke-linecap="round"/>"""


def svg(view_box: str, body: str, title: str) -> str:
    _, _, w, h = view_box.split()
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view_box}" width="{w}" height="{h}" '
            f'role="img" aria-labelledby="t"><title id="t">{title}</title>\n  {body}\n</svg>\n')


def write(rel: str, content: str) -> pathlib.Path:
    path = BRAND / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def render(src: pathlib.Path, out: pathlib.Path, size: int | None = None, width: int | None = None,
           height: int | None = None) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, str(RENDER), str(src), "-o", str(out)]
    if size:
        cmd += ["--size", str(size)]
    if width and height:
        cmd += ["--width", str(width), "--height", str(height)]
    subprocess.run(cmd, check=True, capture_output=True, text=True, stdin=subprocess.DEVNULL)


MIN_RENDER = 256  # Chrome 无头模式直接渲染很小的尺寸不稳定（会输出空图），小图一律先大后小


def read_png_rgba(path: pathlib.Path) -> tuple[int, int, list[bytearray]]:
    """读取 8 位 RGB/RGBA、非隔行的 PNG（Chrome 输出即此格式），返回逐行 RGBA 字节。"""
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"不是 PNG：{path}")
    pos, idat, width = 8, b"", 0
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + length]
        if ctype == b"IHDR":
            width, height, depth, color, _, _, interlace = struct.unpack(">IIBBBBB", body)
            if depth != 8 or color not in (2, 6) or interlace:
                raise ValueError(f"不支持的 PNG 格式：{path}")
            channels = 4 if color == 6 else 3
        elif ctype == b"IDAT":
            idat += body
        pos += 12 + length
    raw = zlib.decompress(idat)
    stride = width * channels
    rows: list[bytearray] = []
    prev = bytearray(stride)
    for y in range(height):
        ftype = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for i in range(stride):
            left = line[i - channels] if i >= channels else 0
            up = prev[i]
            up_left = prev[i - channels] if i >= channels else 0
            if ftype == 1:
                line[i] = (line[i] + left) & 0xFF
            elif ftype == 2:
                line[i] = (line[i] + up) & 0xFF
            elif ftype == 3:
                line[i] = (line[i] + ((left + up) >> 1)) & 0xFF
            elif ftype == 4:
                p = left + up - up_left
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - up_left)
                pred = left if pa <= pb and pa <= pc else (up if pb <= pc else up_left)
                line[i] = (line[i] + pred) & 0xFF
        prev = line
        if channels == 3:
            line = bytearray(b"".join(bytes(line[i:i + 3]) + b"\xff" for i in range(0, stride, 3)))
        rows.append(line)
    return width, height, rows


def write_png_rgba(path: pathlib.Path, width: int, height: int, rows: list[bytearray]) -> None:
    def chunk(ctype: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes(r) for r in rows)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
                     + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def render_small(src: pathlib.Path, out: pathlib.Path, size: int) -> None:
    """普通图标的小尺寸：先按 512 渲染，再用系统 sips 平滑缩小。"""
    big = out.with_name(f".{out.stem}-big.png")
    render(src, big, size=max(512, MIN_RENDER))
    subprocess.run(["sips", "-z", str(size), str(size), str(big), "--out", str(out)],
                   check=True, capture_output=True, stdin=subprocess.DEVNULL)
    big.unlink()
    check_png(out, size)


def render_pixel(src: pathlib.Path, out: pathlib.Path, size: int, factor: int = 16) -> None:
    """像素对齐的小图标：放大 factor 倍渲染，再取每个方块中心像素，原样还原手绘像素。"""
    big = out.with_name(f".{out.stem}-big.png")
    render(src, big, size=size * factor)
    width, height, rows = read_png_rgba(big)
    if width != size * factor or height != size * factor:
        raise RuntimeError(f"放大渲染尺寸不对：{big} {width}×{height}")
    half = factor // 2
    small = [bytearray(b"".join(bytes(rows[y * factor + half][(x * factor + half) * 4:(x * factor + half) * 4 + 4])
                                for x in range(size))) for y in range(size)]
    write_png_rgba(out, size, size, small)
    big.unlink()
    check_png(out, size)


def check_png(path: pathlib.Path, size: int, min_coverage: float = 0.15) -> None:
    """守卫：尺寸必须正确，且非透明像素占比不能过低，防止空图被悄悄交付。"""
    width, height, rows = read_png_rgba(path)
    if (width, height) != (size, size):
        raise RuntimeError(f"{path} 尺寸是 {width}×{height}，应为 {size}×{size}")
    opaque = sum(1 for r in rows for i in range(3, len(r), 4) if r[i] > 16)
    if opaque < size * size * min_coverage:
        raise RuntimeError(f"{path} 几乎是空图（非透明像素 {opaque}/{size * size}），渲染失败")


def build_ico(out: pathlib.Path, pngs: list[tuple[int, pathlib.Path]]) -> None:
    """生成内嵌 PNG 的多尺寸 ICO（只用标准库）。"""
    header = struct.pack("<HHH", 0, 1, len(pngs))
    offset = 6 + 16 * len(pngs)
    entries, blobs = b"", b""
    for size, path in pngs:
        data = path.read_bytes()
        entries += struct.pack("<BBBBHHII", size, size, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
        blobs += data
    out.write_bytes(header + entries + blobs)


LOCKUP_SYMBOL = '<g transform="translate(-12 -12) scale(1.1)">{}</g>'


def build_logo() -> None:
    write("logo/symbol-color.svg", svg("0 0 256 256", color_art("aurora"), "ShellKeep 极光液态寄居蟹 彩色"))
    write("logo/symbol-black.svg", svg("0 0 256 256", mono_art("#000000"), "ShellKeep 主图形 黑色"))
    write("logo/symbol-white.svg", svg("0 0 256 256", mono_art("#FFFFFF"), "ShellKeep 主图形 白色"))
    write("logo/symbol-ui.svg", svg("0 0 256 256", color_art("ui"), "ShellKeep 主图形 界面内极光版"))
    lockups = {
        "lockup-light": (LOCKUP_SYMBOL.format(color_art("ui")) + "\n  " + wordmark(NAVY, UI_DEEP), "浅色底"),
        "lockup-dark": (LOCKUP_SYMBOL.format(color_art("aurora")) + "\n  " + wordmark(CREAM, AURORA_CYAN), "深色底"),
        "lockup-black": (LOCKUP_SYMBOL.format(mono_art("#000000")) + "\n  " + wordmark("#000000", "#000000"), "黑色单色"),
        "lockup-white": (LOCKUP_SYMBOL.format(mono_art("#FFFFFF")) + "\n  " + wordmark("#FFFFFF", "#FFFFFF"), "白色单色"),
    }
    for name, (body, label) in lockups.items():
        path = write(f"logo/{name}.svg", svg("0 0 1220 256", body, f"ShellKeep 横版组合标 {label}"))
        render(path, BRAND / f"logo/png/{name}@2x.png", width=2440, height=512)
    for name in ("symbol-color", "symbol-ui", "symbol-black", "symbol-white"):
        render(BRAND / f"logo/{name}.svg", BRAND / f"logo/png/{name}-1024.png", size=1024)


def app_icon_svg(full_bleed: bool, zoom: float = 1.2427) -> str:
    bg_defs = f"""<defs>
    <linearGradient id="appBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{AURORA_BG_TOP}"/>
      <stop offset="55%" stop-color="{AURORA_BG_MID}"/>
      <stop offset="100%" stop-color="{AURORA_BG_END}"/>
    </linearGradient>
    <radialGradient id="appGlow" cx="25%" cy="18%" r="72%">
      <stop offset="0%" stop-color="{AURORA_CYAN}" stop-opacity="0.44"/>
      <stop offset="58%" stop-color="#60A5FA" stop-opacity="0.14"/>
      <stop offset="100%" stop-color="#A78BFA" stop-opacity="0"/>
    </radialGradient>
  </defs>"""
    art = f'<g transform="translate(118 112) scale(3.05)">\n  {color_art("aurora")}\n  </g>'
    if full_bleed:
        return svg("0 0 1024 1024",
                   f'{bg_defs}\n  <rect width="1024" height="1024" fill="url(#appBg)"/>\n  '
                   f'<rect width="1024" height="1024" fill="url(#appGlow)"/>\n  '
                   f'<g transform="translate(512 512) scale({zoom}) translate(-512 -512)">{art}</g>',
                   "ShellKeep 极光浮岛 网页触摸图标")
    return svg("0 0 1024 1024",
               f'{bg_defs}\n  <rect x="100" y="100" width="824" height="824" rx="186" fill="url(#appBg)"/>\n  '
               f'<rect x="100" y="100" width="824" height="824" rx="186" fill="url(#appGlow)"/>\n  '
               f'<rect x="102" y="102" width="820" height="820" rx="184" fill="none" stroke="#E8FBFF" stroke-opacity="0.22" stroke-width="4"/>\n  {art}',
               "ShellKeep 极光浮岛 App 图标")


def build_app_icon() -> None:
    src = write("app-icon/app-icon.svg", app_icon_svg(full_bleed=False))
    render(src, BRAND / "app-icon/app-icon-1024.png", size=1024)
    iconset = BRAND / "app-icon/AppIcon.iconset"
    iconset.mkdir(parents=True, exist_ok=True)
    # Finder 列表等 16/32px 场景直接复用按像素网格绘制的小图，比大图缩小清晰
    pixel = {16: BRAND / "web/favicon-16.png", 32: BRAND / "web/favicon-32.png"}
    for base in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            px = base * scale
            name = f"icon_{base}x{base}{'@2x' if scale == 2 else ''}.png"
            if px in pixel:
                shutil.copyfile(pixel[px], iconset / name)
            elif px < MIN_RENDER:
                render_small(src, iconset / name, px)
            else:
                render(src, iconset / name, size=px)
                check_png(iconset / name, px)
    subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(BRAND / "app-icon/AppIcon.icns")],
                   check=True, stdin=subprocess.DEVNULL)


def build_web() -> None:
    web = BRAND / "web"
    render_pixel(web / "favicon-16.svg", web / "favicon-16.png", 16)
    render_pixel(web / "favicon-32.svg", web / "favicon-32.png", 32)
    shutil.copyfile(web / "favicon-32.svg", web / "favicon.svg")
    build_ico(web / "favicon.ico", [(16, web / "favicon-16.png"), (32, web / "favicon-32.png")])
    touch = write("web/touch-icon.svg", app_icon_svg(full_bleed=True))
    render_small(touch, web / "apple-touch-icon.png", 180)
    # 安卓会把图标裁成圆形，图形不放大才能整个落在圆形安全区内
    maskable = write("web/maskable-icon.svg", app_icon_svg(full_bleed=True, zoom=1.0))
    render_small(maskable, web / "icon-192.png", 192)
    render(maskable, web / "icon-512.png", size=512)
    manifest = {
        "name": "agy-keep 本地控制台",
        "short_name": "agy-keep",
        "icons": [
            {"src": "icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
        ],
        "theme_color": TILE,
        "background_color": TILE,
        "display": "standalone",
    }
    write("web/site.webmanifest", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")


def build_menubar() -> None:
    menubar = BRAND / "menubar"
    render_pixel(menubar / "menubar-template-18.svg", menubar / "MenubarTemplate.png", 18)
    render_small(menubar / "menubar-template-36.svg", menubar / "MenubarTemplate@2x.png", 36)


def main() -> int:
    if not RENDER.exists():
        print(f"缺少渲染脚本：{RENDER}", file=sys.stderr)
        return 1
    build_web()        # 先出网页小图，App 图标的 16/32 档复用它们
    build_logo()
    build_app_icon()
    build_menubar()
    print("品牌文件包已生成：", BRAND)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
