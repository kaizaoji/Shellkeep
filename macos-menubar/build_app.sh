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
PROJECT_ROOT="${DIR}/.."
BRAND_DIR="${PROJECT_ROOT}/brand"
RES_DIR="${APP_BUNDLE}/Contents/Resources"
RUNTIME_DIR="${RES_DIR}/runtime"
mkdir -p "${RES_DIR}" "${RUNTIME_DIR}"
for icon in "app-icon/AppIcon.icns" "menubar/MenubarTemplate.png" "menubar/MenubarTemplate@2x.png"; do
  if [[ ! -f "${BRAND_DIR}/${icon}" ]]; then
    echo "缺少品牌图标：brand/${icon}，请先运行 python3 brand/build_brand.py" >&2
    exit 1
  fi
  cp "${BRAND_DIR}/${icon}" "${RES_DIR}/"
done

# 内置零依赖 Python 运行时，确保通过 DMG 安装到任意 macOS 机器后开箱即用
cp "${PROJECT_ROOT}/agy_keep.py" "${RUNTIME_DIR}/"
cp -R "${PROJECT_ROOT}/core" "${RUNTIME_DIR}/core"
cp -R "${PROJECT_ROOT}/web" "${RUNTIME_DIR}/web"
find "${RUNTIME_DIR}" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
find "${RUNTIME_DIR}" -name "*.pyc" -delete 2>/dev/null || true
chmod +x "${RUNTIME_DIR}/agy_keep.py"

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
  <string>0.2.16</string>
  <key>CFBundleShortVersionString</key>
  <string>0.2.16</string>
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

# 正式代码签名（绑定 Info.plist、固定 Bundle Identifier 与 Sealed Resources）：
# 彻底消除 ad-hoc linker-signed 的 MacOS error: -67062 (errSecCSUnsigned)，防止子进程触发 macOS tccd / sandboxd 校验风暴！
SIGN_IDENTITY="${SHELLKEEP_CODESIGN_IDENTITY:-}"
if [[ -z "${SIGN_IDENTITY}" ]]; then
  SIGN_IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Developer ID Application:/ {print $2; exit}')"
fi
if [[ -z "${SIGN_IDENTITY}" ]]; then
  SIGN_IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Apple Development:/ {print $2; exit}')"
fi
xattr -cr "${APP_BUNDLE}" 2>/dev/null || true
if [[ -n "${SIGN_IDENTITY}" ]]; then
  echo "正在使用证书签名应用包：${SIGN_IDENTITY}"
  codesign --force --deep --sign "${SIGN_IDENTITY}" --identifier "dev.shellkeep.menubar" "${APP_BUNDLE}"
else
  echo "未检测到钥匙串开发者证书，使用绑定 Info.plist 与 Sealed Resources 的完整 Bundle 签名..."
  codesign --force --deep --sign - --identifier "dev.shellkeep.menubar" "${APP_BUNDLE}"
fi
codesign --verify --deep --strict "${APP_BUNDLE}"
echo "编译与代码签名验证完成：${APP_BUNDLE}"

for arg in "$@"; do
  if [[ "${arg}" == "--install" ]]; then
    if [[ -w "/Applications" ]]; then
      rm -rf "/Applications/ShellKeep.app" "${HOME}/Applications/ShellKeep.app" "${HOME}/Applications/AgyKeep.app"
      cp -R "${APP_BUNDLE}" "/Applications/ShellKeep.app"
      echo "已安装至：/Applications/ShellKeep.app（已自动清理旧重复副本）"
    else
      mkdir -p "${HOME}/Applications"
      rm -rf "${HOME}/Applications/ShellKeep.app" "${HOME}/Applications/AgyKeep.app"
      cp -R "${APP_BUNDLE}" "${HOME}/Applications/ShellKeep.app"
      echo "已安装至：${HOME}/Applications/ShellKeep.app"
    fi
  elif [[ "${arg}" == "--dmg" ]]; then
    VERSION="0.2.16"
    DIST_DIR="${PROJECT_ROOT}/dist"
    DMG_STAGE="$(mktemp -d)"
    DMG_PATH="${DIST_DIR}/ShellKeep-v${VERSION}-macOS.dmg"
    mkdir -p "${DIST_DIR}"
    rm -f "${DMG_PATH}"
    cp -R "${APP_BUNDLE}" "${DMG_STAGE}/ShellKeep.app"
    ln -s /Applications "${DMG_STAGE}/Applications"
    hdiutil create -volname "ShellKeep v${VERSION}" -srcfolder "${DMG_STAGE}" -ov -format UDZO "${DMG_PATH}" >/dev/null
    rm -rf "${DMG_STAGE}"
    echo "已生成 DMG 安装包：${DMG_PATH}"
  fi
done
