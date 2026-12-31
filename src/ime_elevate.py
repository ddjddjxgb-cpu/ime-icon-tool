# -*- coding: utf-8 -*-
"""提权载荷二次校验、自举子进程调度与 CLI 入口模块。"""
import ctypes
import ctypes.wintypes as wt
import os
import secrets
import subprocess
import sys
import tempfile
import time
import winreg

from ime_backup import (
    BackupLoadError,
    _load_all_backups,
    _normalize_iconfile_for_storage,
)
from ime_core import (
    APP_DIR,
    REG_TYPE_MAP,
    _atomic_write_bytes,
    _atomic_write_json,
    _checked_iconindex,
    _is_valid_tip_profile,
    _read_json_file,
    _write_profile_icon,
    ensure_app_dir,
    expand_icon_path,
    find_fallback_icon,
    is_abs_path,
    is_admin,
    is_within,
    normalize_reg_type,
)
from ime_icon import (
    available_font_families,
    render_ico,
    verify_host_dll,
    verify_restore_target_file,
)
from ime_win32 import (
    ERROR_CANCELLED,
    SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW,
    WAIT_OBJECT_0,
    _is_reparse_point,
    _kernel32,
    _resolve_ots_app_dir,
    _shell32,
    get_file_owner_sid,
    list_user_profiles,
    restart_ctfmon,
)


def _entry_script_path():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "ime_icon_tool.pyw")


def _make_elev_payload_path(base):
    token = secrets.token_hex(16)
    return os.path.join(base, "_elev_%d_%s.json" % (os.getpid(), token))


def _cleanup_stale_elev_files(base, max_age_sec=3600):
    now = time.time()
    try:
        entries = list(os.scandir(base))
    except OSError:
        return
    for entry in entries:
        name = entry.name
        if not (name.startswith("_elev_") and (name.endswith(".json") or name.endswith(".json.done"))):
            continue
        try:
            st = entry.stat(follow_symlinks=False)
            if now - st.st_mtime > max_age_sec:
                os.remove(entry.path)
        except OSError:
            pass


def validate_write_payload(payload, app_dir=None):
    """提权写入二次校验，强制绝对路径与 IconIndex == 0，返回归一化绝对路径。"""
    if not isinstance(payload, dict):
        return 3, None
    base = app_dir or APP_DIR
    prof = payload.get("profile")
    value = payload.get("value")
    norm_type = normalize_reg_type(payload.get("type"))

    if not _is_valid_tip_profile(prof):
        return 3, None
    if not isinstance(value, str) or not is_within(value, base):
        return 4, None
    norm_value = os.path.realpath(value)
    if not is_within(norm_value, base):
        return 4, None
    if not os.path.isfile(norm_value):
        return 5, None
    if norm_type is None:
        return 6, None
    idx = _checked_iconindex(payload, max_value=0)
    if idx is None:
        return 8, None
    ok, _why = verify_host_dll(norm_value)
    if not ok:
        return 9, None

    return 0, (prof, norm_value, REG_TYPE_MAP[norm_type], idx)


def _same_icon_target(a, b):
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    ea = os.path.normcase(os.path.normpath(expand_icon_path(a)))
    eb = os.path.normcase(os.path.normpath(expand_icon_path(b)))
    return ea == eb or os.path.normcase(a) == os.path.normcase(b)


def validate_restore_payload(payload, app_dir=None, *, root_key=winreg.HKEY_LOCAL_MACHINE):
    """提权还原二次校验（双源白名单：本地备份或 COM InprocServer32），放行完整 32 位 DWORD。"""
    if not isinstance(payload, dict):
        return 3, None
    base = app_dir or APP_DIR
    prof = payload.get("profile")
    value = payload.get("value")
    norm_type = normalize_reg_type(payload.get("type"))

    if not _is_valid_tip_profile(prof):
        return 3, None
    if norm_type is None:
        return 6, None
    idx = _checked_iconindex(payload)
    if idx is None:
        return 8, None

    norm_value = _normalize_iconfile_for_storage(value, norm_type)
    if norm_value is None:
        return 4, None
    expanded = os.path.normpath(expand_icon_path(norm_value))
    if not is_abs_path(expanded) or is_within(expanded, base):
        return 4, None

    try:
        allb = _load_all_backups(base, quarantine_corrupt=False)
        rec = allb.get(prof)
    except BackupLoadError:
        rec = None
    allowed_backup = rec.get("iconfile") if rec else None
    allowed_fallback = find_fallback_icon(prof, root_key=root_key)
    if not (_same_icon_target(norm_value, allowed_backup) or _same_icon_target(norm_value, allowed_fallback)):
        return 4, None

    if not os.path.exists(expanded):
        return 5, None
    ok, _why = verify_restore_target_file(expanded)
    if not ok:
        return 9, None

    return 0, (prof, norm_value, REG_TYPE_MAP[norm_type], idx)


def elevated_write(payload, app_dir=None, *, root_key=winreg.HKEY_LOCAL_MACHINE):
    """在提权后的实例里执行写入。"""
    rc, parsed = validate_write_payload(payload, app_dir=app_dir)
    if rc != 0:
        return rc
    return _write_profile_icon(*parsed, root_key=root_key)


def elevated_restore(payload, app_dir=None, *, root_key=winreg.HKEY_LOCAL_MACHINE):
    """在提权后的实例里执行还原（双源白名单校验）。"""
    rc, parsed = validate_restore_payload(payload, app_dir=app_dir, root_key=root_key)
    if rc != 0:
        return rc
    return _write_profile_icon(*parsed, root_key=root_key)


def _format_elev_error(code, action="写入"):
    reasons = {
        3: ("目标注册表剖面路径不合法或载荷损坏", "仅允许修改 HKLM\\SOFTWARE\\Microsoft\\CTF\\TIP 下的语言剖面。"),
        4: ("图标文件路径未通过安全白名单校验", "写入仅允许指向程序数据目录绝对路径；还原仅允许指向已备份原值或 COM 主模块。"),
        5: ("目标图标文件不存在", "在写入前文件被移动或删除。"),
        6: ("注册表值类型不受支持", "仅允许 REG_SZ 或 REG_EXPAND_SZ。"),
        7: ("注册表写入被拒绝（访问被拒绝、键不存在或已回滚）", "需要管理员权限且目标输入法剖面仍存在。"),
        8: ("IconIndex 数值越界或格式异常", "写入宿主 DLL 时索引必须为 0；还原时必须是 0..4294967295 的无符号 32 位整数。"),
        9: ("目标文件未通过图标 PE 结构校验", "文件可能损坏、包含可执行节或不含有效图标资源。"),
        10: ("提权子进程执行时发生未预期异常", "已中止写入并记录退出状态，系统注册表未处于半改状态。"),
    }
    what, why = reasons.get(code, ("%s失败（错误码 %d）" % (action, code), "系统返回了未预期的错误状态。"))
    return (
        "【出了什么错】%s（代码 %d）\n"
        "【为什么】%s\n"
        "【怎么办】请点「刷新」重新扫描输入法后重试；如仍失败请查看诊断信息。"
        % (what, code, why)
    )


def _write_done_marker(payload_file, code):
    try:
        _atomic_write_bytes(payload_file + ".done", str(code).encode("utf-8"))
    except OSError:
        pass


def _remove_quietly(*paths):
    for p in paths:
        if not p:
            continue
        try:
            if os.path.exists(p):
                os.remove(p)
        except OSError:
            pass


def _read_done_code(done_path):
    if not done_path or not os.path.exists(done_path):
        return None
    try:
        with open(done_path, "r", encoding="utf-8-sig") as df:
            text = df.read().strip()
        return int(text) if text else -1
    except (OSError, ValueError):
        return -1


def _spawn_elevated(flag, payload_file, action="写入", *, app_dir=None, timeout_ms=30000):
    base = app_dir or APP_DIR
    done_path = payload_file + ".done"
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = subprocess.list2cmdline([flag, payload_file])
    else:
        exe = sys.executable
        params = subprocess.list2cmdline([_entry_script_path(), flag, payload_file])

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.hwnd = None
    sei.lpVerb = "runas"
    sei.lpFile = exe
    sei.lpParameters = params
    sei.lpDirectory = base
    sei.nShow = 0

    sh = _shell32()
    k32 = _kernel32()
    if not sh.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.get_last_error()
        _remove_quietly(done_path, payload_file)
        hint = "用户在 UAC 弹窗中点了「否」" if err == ERROR_CANCELLED else "系统策略阻止或启动失败"
        return False, (
            "【出了什么错】UAC 提权未启动或被取消（代码 %d）\n"
            "【为什么】写 HKLM 注册表需要管理员确认，%s。\n"
            "【怎么办】重试并在 UAC 弹窗中点击「是」；当前系统状态未做任何改动。"
            % (err, hint)
        )

    hproc = sei.hProcess
    try:
        if hproc:
            wait_res = k32.WaitForSingleObject(hproc, timeout_ms)
            if wait_res != WAIT_OBJECT_0:
                return False, (
                    "【出了什么错】等待提权%s超时\n"
                    "【为什么】提权子进程未在 %d 秒内结束。\n"
                    "【怎么办】请确认没有被后台弹窗阻塞，可重试或注销后重登再试。"
                    % (action, timeout_ms // 1000)
                )
            code = _read_done_code(done_path)
            if code is None:
                exit_code = wt.DWORD(0)
                if k32.GetExitCodeProcess(hproc, ctypes.byref(exit_code)) and exit_code.value != 0:
                    code = int(exit_code.value)
                else:
                    code = -1
        else:
            deadline = time.monotonic() + (timeout_ms / 1000.0)
            code = None
            while time.monotonic() < deadline:
                code = _read_done_code(done_path)
                if code is not None:
                    break
                time.sleep(0.1)
            if code is None:
                return False, (
                    "【出了什么错】等待提权%s超时\n"
                    "【为什么】未收到提权子进程返回状态。\n"
                    "【怎么办】请重试或以管理员身份运行本程序。" % action
                )

        if code == 0:
            return True, "%s成功" % action
        return False, _format_elev_error(code, action)
    finally:
        if hproc:
            k32.CloseHandle(hproc)
        _remove_quietly(done_path, payload_file)


def _run_elevated(
    action, flag, profile, value, vtype, iconindex, validator, runner,
    *, extra=None, app_dir=None, root_key=winreg.HKEY_LOCAL_MACHINE,
):
    base = app_dir or APP_DIR
    norm_type = normalize_reg_type(vtype)
    if norm_type is None:
        return False, _format_elev_error(6, action)
    raw_idx = 0 if iconindex is None else iconindex
    idx = _checked_iconindex({"iconindex": raw_idx})
    if idx is None:
        return False, _format_elev_error(8, action)

    payload = dict(profile=profile, value=value, type=norm_type, iconindex=idx)
    if extra:
        payload.update(extra)
    rc, _parsed = validator(payload, app_dir=base)
    if rc != 0:
        return False, _format_elev_error(rc, action)

    if is_admin():
        code = runner(payload, app_dir=base, root_key=root_key)
        return (True, "%s成功" % action) if code == 0 else (False, _format_elev_error(code, action))

    ensure_app_dir(base)
    _cleanup_stale_elev_files(base)
    payload_file = _make_elev_payload_path(base)
    _atomic_write_json(payload_file, payload)
    return _spawn_elevated(flag, payload_file, action, app_dir=base)


def run_elevated_write(profile, value, vtype, iconindex=0, *, app_dir=None):
    """写注册表（已是管理员则直接同进程写入，否则先校验再拉起提权副本）；返回 (ok, 说明)。"""
    return _run_elevated(
        "写入", "--elevate-write", profile, value, vtype, iconindex,
        validate_write_payload, elevated_write, app_dir=app_dir,
    )


def run_elevated_restore(profile, iconfile, icontype, iconindex=0, *, app_dir=None):
    """还原原始值。IconIndex 与 IconFile 一起写回（iconindex=None 兜底按 0 处理）。"""
    return _run_elevated(
        "还原", "--elevate-restore", profile, iconfile, icontype, iconindex,
        validate_restore_payload, elevated_restore,
        extra={"restore": True}, app_dir=app_dir,
    )


def _emit_self_check_error(stage, exc):
    if sys.stderr is not None:
        try:
            sys.stderr.write("self-check [%s]: %s: %s\n" % (stage, type(exc).__name__, exc))
            sys.stderr.flush()
        except Exception:
            pass


def _run_headless_self_check():
    """无头自检：验证冻结 EXE 的模块完整性、渲染/PE 构建、Tcl/Tk 预览初始化与安全拒绝路径。"""
    for env_key in ("TCL_LIBRARY", "TK_LIBRARY"):
        val = os.environ.get(env_key)
        if val and not os.path.isdir(val):
            os.environ.pop(env_key, None)

    try:
        import inspect  # noqa: F401
        import io
        import pathlib  # noqa: F401
        import zipfile  # noqa: F401
        import tkinter as tk
        from tkinter import filedialog, font as tkfont, messagebox, ttk
        from PIL import Image, ImageDraw, ImageFont, ImageTk  # noqa: F401
        import ime_gui  # noqa: F401
        import ime_gui_actions  # noqa: F401
        import ime_gui_steps  # noqa: F401
        import peicon
    except Exception as exc:
        _emit_self_check_error("import", exc)
        return 20

    try:
        fams = available_font_families()
        fp, fi = fams[0][1].get("常规") or next(iter(fams[0][1].values()))
        with tempfile.TemporaryDirectory() as td:
            ico = render_ico("A", fp, fi, 0.86)
            dll = peicon.build_icon_dll(ico)
            dll_path = os.path.join(td, "selfcheck.dll")
            _atomic_write_bytes(dll_path, dll)
            ok, _why = verify_host_dll(dll_path)
            if not ok:
                return 21
            outside = os.path.join(os.path.dirname(td), "_outside_selfcheck.json")
            rc_w = handle_cli(["ImeIconTool.exe", "--elevate-write", outside], app_dir=td)
            rc_r = handle_cli(["ImeIconTool.exe", "--elevate-restore", outside], app_dir=td)
            if rc_w != 4 or rc_r != 4:
                return 22
    except Exception as exc:
        _emit_self_check_error("render-pe-cli", exc)
        return 21

    root = None
    try:
        root = tk.Tk()
        root.withdraw()
        _ = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        ttk.Style(root).configure("Treeview", rowheight=26)
        _ = (filedialog.askopenfilename, filedialog.asksaveasfilename, messagebox.showinfo)
        im = Image.open(io.BytesIO(ico)).convert("RGBA")
        _ph = ImageTk.PhotoImage(im, master=root)
        root.update_idletasks()
    except Exception as exc:
        _emit_self_check_error("tk-preview", exc)
        return 23
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass
    return 0


def handle_cli(argv=None, app_dir=None, *, root_key=winreg.HKEY_LOCAL_MACHINE):
    """提权副本与无头自检入口。返回 None 表示正常启动界面；返回 int 表示 CLI 退出码。"""
    args = sys.argv if argv is None else argv
    if "--self-check" in args:
        return _run_headless_self_check()

    if "--elevate-write" not in args and "--elevate-restore" not in args:
        return None

    restore = "--elevate-restore" in args
    flag = "--elevate-restore" if restore else "--elevate-write"
    idx = args.index(flag)
    if idx + 1 >= len(args):
        return 4
    pf = args[idx + 1]

    if app_dir is not None:
        if not is_within(pf, app_dir):
            return 4
        effective_base = app_dir
    else:
        if is_within(pf, APP_DIR) and not _is_reparse_point(pf):
            effective_base = APP_DIR
        else:
            effective_base = _resolve_ots_app_dir(pf)
            if not effective_base:
                return 4

    try:
        try:
            payload = _read_json_file(pf)
        except (OSError, ValueError):
            _write_done_marker(pf, 3)
            return 3
        if restore:
            code = elevated_restore(payload, app_dir=effective_base, root_key=root_key)
        else:
            code = elevated_write(payload, app_dir=effective_base, root_key=root_key)
        _write_done_marker(pf, code)
        return code
    except Exception:
        _write_done_marker(pf, 10)
        return 10


__all__ = [
    "SHELLEXECUTEINFOW",
    "_format_elev_error",
    "_make_elev_payload_path",
    "_read_done_code",
    "_resolve_ots_app_dir",
    "_spawn_elevated",
    "_write_done_marker",
    "elevated_restore",
    "elevated_write",
    "get_file_owner_sid",
    "handle_cli",
    "list_user_profiles",
    "restart_ctfmon",
    "run_elevated_restore",
    "run_elevated_write",
    "validate_restore_payload",
    "validate_write_payload",
]
