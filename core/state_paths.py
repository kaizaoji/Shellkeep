"""状态目录与环境变量的唯一解析实现（纯标准库、无副作用、不创建任何目录）。

单独成文件是为了让 `shellkeep mcp` 轻量进程不导入 core.engine 也能用同一份规则；
Swift 菜单栏 App 的 `ShellKeepStatePaths` 是同规则的镜像，改这里必须同步改 Swift。
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping

NEW_STATE_RELPATH = ".local/state/shellkeep"
LEGACY_STATE_RELPATH = ".local/state/agy-switch"
# 优先级从高到低；AGY_SWITCH_STATE_DIR 是更早期的历史变量，保留兜底以免老环境失联
STATE_DIR_ENV_KEYS = ("SHELLKEEP_STATE_DIR", "AGY_KEEP_STATE_DIR", "AGY_SWITCH_STATE_DIR")
BIN_DIR_ENV_KEYS = ("SHELLKEEP_BIN_DIR", "AGY_KEEP_BIN_DIR", "AGY_SWITCH_BIN_DIR")


def first_env(keys: tuple[str, ...], env: Mapping[str, str] | None = None) -> str:
    """按优先级返回第一个去空白后非空的环境变量值，都没有则返回空串。"""
    source = os.environ if env is None else env
    for key in keys:
        value = str(source.get(key) or "").strip()
        if value:
            return value
    return ""


def is_populated(path: Path) -> bool:
    """目录里确有 ShellKeep 数据才算「有数据」，误建的空目录不算。"""
    return os.path.isdir(path) and (
        os.path.isfile(os.path.join(path, "ui_config.json")) or os.path.isdir(os.path.join(path, "instances"))
    )


def same_physical(first: Path, second: Path) -> bool:
    """两个路径是否落在同一物理目录（兼容软链 agy-switch -> shellkeep 时为真）。"""
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def resolve_default_state_root(
    home: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, str]:
    """返回 `(状态目录, 告警)`；告警非空表示新旧两个目录各有一份数据，需要用户处理。"""
    override = first_env(STATE_DIR_ENV_KEYS, env)
    if override:
        return Path(override).expanduser(), ""

    home_path = Path(home) if home is not None else Path.home()
    new_dir = home_path / NEW_STATE_RELPATH
    old_dir = home_path / LEGACY_STATE_RELPATH
    if is_populated(new_dir):
        if is_populated(old_dir) and not same_physical(new_dir, old_dir):
            return new_dir, (
                f"检测到新旧两个状态目录都有数据，当前使用 {new_dir}；"
                f"旧目录 {old_dir} 里的数据未合并也未删除，请核对后手动处理。"
            )
        return new_dir, ""
    # 新目录不存在或只是误建的空目录：旧目录还在就继续用旧的，避免空目录遮蔽已有状态
    if os.path.exists(old_dir):
        return old_dir, ""
    return new_dir, ""
