#!/usr/bin/env bash
set -euo pipefail

# 软链的比较与原子替换统一由 agy_keep.py 的 install_symlinks() 完成，这里不另写一份；
# 安装位置可用 SHELLKEEP_BIN_DIR（兼容 AGY_KEEP_BIN_DIR）覆盖。
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
python3 "${SCRIPT_DIR}/agy_keep.py" install
