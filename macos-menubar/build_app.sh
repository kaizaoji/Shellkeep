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

echo "正在编译 Gemini 后台驱动与本机 MCP 代理..."
swiftc -O \
  -framework AppKit \
  -framework ApplicationServices \
  -framework Foundation \
  "${DIR}"/GeminiAX/*.swift \
  -o "${MACOS_DIR}/gemini-ax-driver"
swiftc -O \
  -framework Foundation \
  "${DIR}/ShellKeepMCP.swift" \
  -o "${MACOS_DIR}/shellkeep-mcp"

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
  <string>0.5.6</string>
  <key>CFBundleShortVersionString</key>
  <string>0.5.6</string>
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
  <key>NSAppleEventsUsageDescription</key>
  <string>ShellKeep 需要向 Terminal 或 iTerm2 发送 AppleEvents 以定位和拉起受管终端窗口。</string>
</dict>
</plist>
EOF

chmod +x "${MACOS_DIR}/ShellKeep" "${MACOS_DIR}/gemini-ax-driver" "${MACOS_DIR}/shellkeep-mcp"

# 正式代码签名（强制要求开发者证书绑定 Info.plist、固定 TeamIdentifier 与 Sealed Resources）：
# 彻底消除 ad-hoc 签名引发的 MacOS error: -67062 (errSecCSUnsigned) 及跨构建 cdhash 漂移导致的 macOS tccd / sandboxd 校验风暴！
ALLOW_ADHOC=0
for arg in "$@"; do
  if [[ "${arg}" == "--allow-adhoc" ]]; then
    ALLOW_ADHOC=1
  fi
done
SIGN_IDENTITY="${SHELLKEEP_CODESIGN_IDENTITY:-}"
if [[ -z "${SIGN_IDENTITY}" ]]; then
  SIGN_IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Developer ID Application:/ {print $2; exit}')"
fi
if [[ -z "${SIGN_IDENTITY}" ]]; then
  SIGN_IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Apple Development:/ {print $2; exit}')"
fi
xattr -cr "${APP_BUNDLE}" 2>/dev/null || true

# 先签内置二进制、再签整包。整包签名不能带 --deep：它会用主程序的 identifier 重签内置二进制，
# 覆盖掉各自独立的身份，导致辅助功能授权认错程序。
sign_bundle() {
  codesign --force "$@" --identifier "dev.shellkeep.menubar.gemini-ax" "${MACOS_DIR}/gemini-ax-driver"
  codesign --force "$@" --identifier "dev.shellkeep.menubar.mcp" "${MACOS_DIR}/shellkeep-mcp"
  codesign --force "$@" --identifier "dev.shellkeep.menubar" "${APP_BUNDLE}"
}
if [[ -n "${SIGN_IDENTITY}" ]]; then
  echo "正在使用开发者证书正式签名应用包：${SIGN_IDENTITY}"
  sign_bundle --options runtime --sign "${SIGN_IDENTITY}"
elif [[ "${ALLOW_ADHOC}" == "1" ]]; then
  echo "警告：显式指定了 --allow-adhoc，使用无证书 Bundle 签名（仅限本地临时调试，勿用于正式安装或发布）..." >&2
  sign_bundle --sign -
else
  echo "错误：钥匙串中未检测到可用的 Apple 代码签名证书（Developer ID Application 或 Apple Development）。" >&2
  echo "无证书 ad-hoc 签名会导致 macOS TCC 无法跨版本持久化缓存权限并可能引发 tccd 校验风暴；若仅做临时调试请显式传入 --allow-adhoc。" >&2
  exit 1
fi
codesign --verify --deep --strict "${APP_BUNDLE}"
echo "编译与代码签名验证完成：${APP_BUNDLE}"

# 复制实体文件而不是软链：链接指向桌面目录时，Gemini.app 拉起它会触发系统权限弹窗。
# 先写同目录临时文件再改名，正在运行的旧进程不受影响，也不会出现半个文件。
install_binary() {
  local source="$1" target="$2" staged
  staged="$(mktemp "${target}.XXXXXX")"
  if cp "${source}" "${staged}" && chmod 0755 "${staged}" && mv -f "${staged}" "${target}"; then
    echo "已安装：${target}"
  else
    rm -f "${staged}"
    echo "安装失败：${target}" >&2
    return 1
  fi
}

# 使用 ditto 先暂存到同目录再原子替换，失败时如实汇报恢复结果且绝不删未恢复旧版；绝不触碰 ~/.local/state/ 下的任何用户备份
install_app_bundle() {
  local target_dir="$1"
  local target_app="${target_dir}/ShellKeep.app"
  local staged_app="${target_dir}/.ShellKeep.app.staging.$$"
  local backup_app="${target_dir}/.ShellKeep.app.old.$$"
  mkdir -p "${target_dir}"

  # 检查上次安装是否曾在两次 mv 之间中断并留下 .ShellKeep.app.old.*，发现后明确提示且不静默忽略或删除
  local old_leftovers=()
  local item
  for item in "${target_dir}"/.ShellKeep.app.old.*; do
    [[ -e "${item}" ]] && old_leftovers+=("${item}")
  done
  if (( ${#old_leftovers[@]} > 0 )); then
    if [[ ! -e "${target_app}" ]]; then
      echo "错误：检测到上次安装中断遗留的旧版目录（${old_leftovers[*]}），且当前 ${target_app} 不存在；未自动删除，请先核对或将其移回 ${target_app} 后再安装。" >&2
      return 1
    fi
    echo "提示：检测到上次安装遗留的暂存旧版目录（${old_leftovers[*]}），本次未自动删除，请确认新版正常后按需手动清理。" >&2
  fi

  rm -rf "${staged_app}" "${backup_app}"
  if ! ditto "${APP_BUNDLE}" "${staged_app}"; then
    rm -rf "${staged_app}"
    echo "安装应用包失败：ditto 复制到 ${staged_app} 失败" >&2
    return 1
  fi
  local had_old=0
  if [[ -e "${target_app}" ]]; then
    if ! mv "${target_app}" "${backup_app}"; then
      rm -rf "${staged_app}"
      echo "安装应用包失败：无法暂存旧版 ${target_app}" >&2
      return 1
    fi
    had_old=1
  fi
  if mv "${staged_app}" "${target_app}"; then
    rm -rf "${backup_app}"
    echo "已安装至：${target_app}（ditto 原子替换，保持 Bundle ID 与签名身份连续）"
  else
    rm -rf "${staged_app}"
    if [[ "${had_old}" == "1" && -e "${backup_app}" ]]; then
      if mv "${backup_app}" "${target_app}"; then
        echo "安装应用包失败：替换 ${target_app} 失败，已自动恢复旧版" >&2
      else
        echo "安装应用包失败：替换 ${target_app} 失败，且旧版未能自动恢复；旧版仍完整暂存在 ${backup_app}（未删除），请手动移回 ${target_app}" >&2
      fi
    else
      echo "安装应用包失败：替换 ${target_app} 失败" >&2
    fi
    return 1
  fi
}

for arg in "$@"; do
  if [[ "${arg}" == "--install" ]]; then
    BIN_DIR="${SHELLKEEP_BIN_DIR:-${AGY_KEEP_BIN_DIR:-${AGY_SWITCH_BIN_DIR:-${HOME}/.local/bin}}}"
    mkdir -p "${BIN_DIR}"
    install_binary "${MACOS_DIR}/shellkeep-mcp" "${BIN_DIR}/shellkeep-mcp"
    install_binary "${MACOS_DIR}/gemini-ax-driver" "${BIN_DIR}/shellkeep-gemini-ax"
    if [[ -w "/Applications" ]]; then
      rm -rf "${HOME}/Applications/ShellKeep.app" "${HOME}/Applications/AgyKeep.app"
      install_app_bundle "/Applications"
    else
      rm -rf "${HOME}/Applications/AgyKeep.app"
      install_app_bundle "${HOME}/Applications"
    fi
  elif [[ "${arg}" == "--dmg" ]]; then
    VERSION="0.5.6"
    DIST_DIR="${PROJECT_ROOT}/dist"
    DMG_PATH="${DIST_DIR}/ShellKeep-v${VERSION}-macOS.dmg"
    mkdir -p "${DIST_DIR}"
    rm -f "${DMG_PATH}"
    (
      DMG_STAGE="$(mktemp -d)"
      trap 'rm -rf "${DMG_STAGE}"' EXIT
      cp -R "${APP_BUNDLE}" "${DMG_STAGE}/ShellKeep.app"
      ln -s /Applications "${DMG_STAGE}/Applications"
      hdiutil create -volname "ShellKeep v${VERSION}" -srcfolder "${DMG_STAGE}" -ov -format UDZO "${DMG_PATH}" >/dev/null
    )
    echo "已生成 DMG 安装包：${DMG_PATH}"
  fi
done
