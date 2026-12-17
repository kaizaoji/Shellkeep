# agy-keep 品牌图标包 · 搬进终端的寄居蟹

寄居蟹背着一个终端窗口当壳：壳（账号）可以换，住在里面的还是同一只（会话）。
总览页：用浏览器打开 `brand/preview.html`。

## 重新生成
```bash
python3 brand/build_brand.py
```
改图只改 `build_brand.py`（大图形定义）或 `web/favicon-16.svg`、`web/favicon-32.svg`、`menubar/menubar-template-*.svg`（按像素网格手绘的小图）。每次运行覆盖固定文件名，不会堆积副本。脚本会检查每张小图的尺寸，并拦下空图。

## 文件清单
| 目录 | 文件 | 用途 |
|---|---|---|
| `logo/` | `symbol-color.svg` / `symbol-black.svg` / `symbol-white.svg` | 主图形：彩色、黑色单色、白色单色（单色版的瞳孔是真正镂空） |
| `logo/` | `symbol-ui.svg` | **界面内专用蓝色版**（浅蓝蟹身 `#5B8CFF` + 深蓝窗口 `#1E3E9E`），控制台和菜单栏弹窗页脚使用，外面套一个跟随主题的玻璃小方块 |
| `logo/` | `lockup-light.svg` / `lockup-dark.svg` | 横版组合标，浅色底 / 深色底 |
| `logo/` | `lockup-black.svg` / `lockup-white.svg` | 横版单色版 |
| `logo/png/` | `*-1024.png`、`*@2x.png` | 以上各版的 PNG（透明底） |
| `app-icon/` | `AppIcon.icns`、`AppIcon.iconset/` | macOS App 图标，16–1024 共 10 档；16、32 档用像素版 |
| `app-icon/` | `app-icon.svg`、`app-icon-1024.png` | App 图标源文件与 1024 大图 |
| `web/` | `favicon.ico` | 浏览器图标，内含 16、32 两张像素对齐 PNG |
| `web/` | `favicon.svg` | 高清屏用的 32 格矢量图标 |
| `web/` | `favicon-16.png` / `favicon-32.png` | 单独的像素图标 |
| `web/` | `apple-touch-icon.png`（180） | iPhone / iPad 添加到主屏幕 |
| `web/` | `icon-192.png` / `icon-512.png`、`site.webmanifest` | 安卓与 PWA，图形落在圆形安全区内 |
| `menubar/` | `MenubarTemplate.png`（18）/ `MenubarTemplate@2x.png`（36） | macOS 菜单栏模板图标，纯黑加透明，系统自动反色 |

## 配色（2026-12 极光浮岛版 · 方案 A）
| 用途 | HEX |
|---|---|
| 极光深海夜底（App 图标底） | `#0B1A36` → `#132B54` → `#221F56` + `#5CF2E8` 极光青径向微光 |
| 液态玻璃终端壳（暗底/App） | `#7EF9F0` → `#53A8FF` → `#8B6CFF` + 顶部玻璃高光与 `#E8FBFF` 细描边 |
| 界面内终端壳（`symbol-ui`） | `#38BDF8` → `#2563EB` → `#7C3AED`，配 `#5EEAD4` → `#60A5FA` 蟹身 |
| 墨蓝（浅色底字标） | `#11284B` |
| 极光白（深色底字标与光标） | `#F5FAFF` / `#FFFFFF` |

## 网页接入写法
```html
<link rel="icon" href="/favicon.ico" sizes="16x16 32x32">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
```
本项目的本地控制台不提供静态文件，`web/index.html`、`web/popover.html` 已把 16/32px 图标以 base64 内联；改图后要重新内联。

## 界面内与界面外的分工（2026-12-07 用户确认）
- **界面外**（App 图标、浏览器标签页、菜单栏、对外宣传）：用珊瑚红品牌色，在程序坞和标签页里更醒目。
- **界面内**（控制台、弹窗等冷色浅蓝玻璃界面）：用 `symbol-ui.svg` 蓝色版，放进 `.brand-mark-tile` 玻璃小方块，避免珊瑚红在冷色界面里显得突兀。
- 像素版小图标只用于浏览器标签页，不要放进界面。

## 使用规范
- 最小尺寸：主图形不小于 16px（16、32px 必须用像素版）；横版高度不小于 24px。
- 留白：四周至少留出窗口光标块的宽度。
- 不要：拉伸变形、给图形加阴影或描边、更换珊瑚红和墨蓝的位置、在浅青绿以外的彩色底上用彩色版（改用单色版）。

## 已知问题
- 横版字标是描边线条，正式印刷或切割前需要在矢量软件里转成轮廓。
- 单色版里蟹身和窗口线框相连，小尺寸下略显一团。
- 未做商标检索。红色螃蟹加程序员工具，可能让人联想到 Rust 吉祥物 Ferris。
