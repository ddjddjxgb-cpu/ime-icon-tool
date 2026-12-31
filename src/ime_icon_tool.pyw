# -*- coding: utf-8 -*-
"""
输入法任务栏图标工具（面向外部用户）
====================================
把 Windows 任务栏「输入指示器」上某个输入法的图标，换成你自己指定的字。

本文件是 GUI 与提权 CLI 统一入口，按职责拆分为以下模块：
  - `src/ime_core.py`        常量、路径收敛、原子 IO 与注册表读写
  - `src/ime_icon.py`        字体探测、图标渲染、宿主 DLL 校验与清理
  - `src/ime_backup.py`      原始配置备份、损坏隔离、导出与受限导入
  - `src/ime_win32.py`       ShellExecuteExW、NTFS SID、OTS UAC 与 ctfmon 刷新
  - `src/ime_elevate.py`     提权载荷校验、自举子进程调度与 CLI 入口
  - `src/ime_gui.py`         Tkinter 向导主框架（联动 `ime_gui_steps.py` / `ime_gui_actions.py`）
  - `src/peicon.py`          纯 Python 构造与校验 x64 纯资源图标宿主 DLL

运行：pythonw.exe src\\ime_icon_tool.pyw
"""
import os
import sys


def _ensure_src_on_path():
    """让同目录模块在源码运行与 PyInstaller 打包两种模式下均可导入。"""
    try:
        here = os.path.dirname(os.path.abspath(__file__))
    except NameError:
        return
    if here and here not in sys.path:
        sys.path.insert(0, here)


_ensure_src_on_path()

import peicon  # noqa: E402, F401
from ime_backup import (  # noqa: E402, F401
    BackupLoadError,
    _backup_paths,
    _load_all_backups,
    _normalize_backup_record,
    export_backups_to_file,
    import_backups_from_file,
    load_backup,
    save_backup,
)
from ime_core import (  # noqa: E402, F401
    APP_DIR,
    APP_NAME,
    BAD_CHARS,
    DEFAULT_STYLE,
    ICON_STYLES,
    LOG_TXT,
    MAX_DWORD,
    REG_TYPE_MAP,
    SIZES,
    TIP_ROOT,
    WEIGHTS,
    _atomic_write_bytes,
    _atomic_write_json,
    _checked_iconindex,
    _is_valid_tip_profile,
    _read_json_file,
    _read_profile,
    _write_profile_icon,
    enable_dpi_awareness,
    ensure_app_dir,
    enum_imes,
    expand_icon_path,
    find_fallback_icon,
    is_abs_path,
    is_admin,
    is_within,
    normalize_reg_type,
    profile_hash,
    reg_value_type_name,
    resolve_system_exe,
    strip_path_quotes,
    validate_char,
)
from ime_elevate import (  # noqa: E402, F401
    SHELLEXECUTEINFOW,
    _format_elev_error,
    _make_elev_payload_path,
    _resolve_ots_app_dir,
    _spawn_elevated,
    _write_done_marker,
    elevated_restore,
    elevated_write,
    get_file_owner_sid,
    handle_cli,
    list_user_profiles,
    restart_ctfmon,
    run_elevated_restore,
    run_elevated_write,
    validate_restore_payload,
    validate_write_payload,
)
from ime_gui import App  # noqa: E402, F401
from ime_icon import (  # noqa: E402, F401
    FALLBACK_FONT_FAMILIES,
    FONT_FAMILIES,
    available_font_families,
    available_fonts,
    cleanup_unused_dlls,
    prepare_host_dll,
    render_ico,
    verify_host_dll,
    verify_restore_target_file,
)


def _drop_stale_tcl_env():
    """若 TCL_LIBRARY / TK_LIBRARY 指向不存在的目录，则移除之以免 tkinter 启动失败。"""
    for k in ("TCL_LIBRARY", "TK_LIBRARY"):
        v = os.environ.get(k)
        if v and not os.path.isdir(v):
            os.environ.pop(k, None)


def main():
    _ensure_src_on_path()
    cli_rc = handle_cli()
    if cli_rc is not None:
        return cli_rc
    enable_dpi_awareness()
    _drop_stale_tcl_env()
    ensure_app_dir()
    import tkinter as tk
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
