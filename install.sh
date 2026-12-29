#!/usr/bin/env bash
set -euo pipefail

# 软链的比较与原子替换统一由 agy_keep.py 的 install_symlinks() 完成，这里不另写一份；
# 安装位置可用 SHELLKEEP_BIN_DIR（兼容 AGY_KEEP_BIN_DIR）覆盖。
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
python3 "${SCRIPT_DIR}/agy_keep.py" install

# 以下两个原生组件只用于 macOS 上的 Gemini.app
[[ "$(uname -s)" == "Darwin" ]] || exit 0

BIN_DIR="${SHELLKEEP_BIN_DIR:-${AGY_KEEP_BIN_DIR:-${AGY_SWITCH_BIN_DIR:-${HOME}/.local/bin}}}"
MENUBAR_DIR="${SCRIPT_DIR}/macos-menubar"
BUILT_DIR="${MENUBAR_DIR}/ShellKeep.app/Contents/MacOS"
mkdir -p "${BIN_DIR}"

# 必须复制实体文件，不能像上面的命令那样用软链：链接指向桌面目录时，Gemini.app 拉起它会触发系统权限弹窗。
# 先写同目录临时文件再改名，不会出现半个文件。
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

if [[ -x "${BUILT_DIR}/shellkeep-mcp" && -x "${BUILT_DIR}/gemini-ax-driver" ]]; then
  install_binary "${BUILT_DIR}/shellkeep-mcp" "${BIN_DIR}/shellkeep-mcp"
  install_binary "${BUILT_DIR}/gemini-ax-driver" "${BIN_DIR}/shellkeep-gemini-ax"
elif [[ -f "${MENUBAR_DIR}/ShellKeepMCP.swift" && -d "${MENUBAR_DIR}/GeminiAX" ]] && xcode-select -p >/dev/null 2>&1 && command -v swiftc >/dev/null 2>&1; then
  # 未装命令行工具时 swiftc 只是占位程序，直接调用会弹出安装窗口，所以先查 xcode-select
  BUILD_DIR="$(mktemp -d)"
  trap 'rm -rf "${BUILD_DIR}"' EXIT
  echo "正在编译 Gemini 后台驱动与本机 MCP 代理..."
  swiftc -O -framework Foundation "${MENUBAR_DIR}/ShellKeepMCP.swift" -o "${BUILD_DIR}/shellkeep-mcp"
  swiftc -O -framework AppKit -framework ApplicationServices -framework Foundation \
    "${MENUBAR_DIR}"/GeminiAX/*.swift -o "${BUILD_DIR}/gemini-ax-driver"
  install_binary "${BUILD_DIR}/shellkeep-mcp" "${BIN_DIR}/shellkeep-mcp"
  install_binary "${BUILD_DIR}/gemini-ax-driver" "${BIN_DIR}/shellkeep-gemini-ax"
else
  echo "未安装 Gemini 桌面端组件：没有找到已编译的程序，也没有 Xcode 命令行工具。其他命令不受影响。" >&2
fi
