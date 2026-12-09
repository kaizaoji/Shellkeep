#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_BUNDLE="${DIR}/ShellKeep.app"
LEGACY_BUNDLE="${DIR}/AgyKeep.app"
MACOS_DIR="${APP_BUNDLE}/Contents/MacOS"
PLIST_PATH="${APP_BUNDLE}/Contents/Info.plist"

rm -rf "${APP_BUNDLE}" "${LEGACY_BUNDLE}"
mkdir -p "${MACOS_DIR}"

echo "正在编译 ShellKeep 菜单栏应用（零第三方依赖）..."
swiftc -O \
  -framework AppKit \
  -framework Foundation \
  -framework WebKit \
  "${DIR}/AgyKeepMenuBar.swift" \
  -o "${MACOS_DIR}/ShellKeep"

# 品牌图标统一来自 brand/（由 brand/build_brand.py 生成），这里只复制、不另存副本
BRAND_DIR="${DIR}/../brand"
RES_DIR="${APP_BUNDLE}/Contents/Resources"
mkdir -p "${RES_DIR}"
for icon in "app-icon/AppIcon.icns" "menubar/MenubarTemplate.png" "menubar/MenubarTemplate@2x.png"; do
  if [[ ! -f "${BRAND_DIR}/${icon}" ]]; then
    echo "缺少品牌图标：brand/${icon}，请先运行 python3 brand/build_brand.py" >&2
    exit 1
  fi
  cp "${BRAND_DIR}/${icon}" "${RES_DIR}/"
done

cat > "${PLIST_PATH}" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>ShellKeep</string>
  <key>CFBundleDisplayName</key>
  <string>ShellKeep</string>
  <key>CFBundleIdentifier</key>
  <string>dev.shellkeep.menubar</string>
  <key>CFBundleVersion</key>
  <string>0.2.0</string>
  <key>CFBundleShortVersionString</key>
  <string>0.2.0</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleExecutable</key>
  <string>ShellKeep</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

chmod +x "${MACOS_DIR}/ShellKeep"
echo "编译完成：${APP_BUNDLE}"

if [[ "${1:-}" == "--install" ]]; then
  mkdir -p "${HOME}/Applications"
  rm -rf "${HOME}/Applications/ShellKeep.app" "${HOME}/Applications/AgyKeep.app"
  cp -R "${APP_BUNDLE}" "${HOME}/Applications/ShellKeep.app"
  echo "已安装至：${HOME}/Applications/ShellKeep.app"
fi
