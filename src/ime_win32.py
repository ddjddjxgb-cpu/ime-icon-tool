# -*- coding: utf-8 -*-
"""Windows ShellExecuteExW、NTFS 所有者 SID、ProfileList 与 ctfmon 重启底层封装。"""
import ctypes
import ctypes.wintypes as wt
import os
import re
import subprocess
import time
import winreg

from ime_core import expand_icon_path, is_abs_path, resolve_system_exe

SEE_MASK_NOCLOSEPROCESS = 0x00000040
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
ERROR_CANCELLED = 1223
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001

TRUSTED_ADMIN_SIDS = {"S-1-5-32-544", "S-1-5-18"}
_ELEV_FILENAME_RE = re.compile(r"^_elev_\d+_[0-9a-f]{16,64}\.json$")
_PROFILE_LIST_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("fMask", wt.ULONG),
        ("hwnd", wt.HWND),
        ("lpVerb", wt.LPCWSTR),
        ("lpFile", wt.LPCWSTR),
        ("lpParameters", wt.LPCWSTR),
        ("lpDirectory", wt.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wt.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wt.LPCWSTR),
        ("hkeyClass", wt.HKEY),
        ("dwHotKey", wt.DWORD),
        ("hIconOrMonitor", wt.HANDLE),
        ("hProcess", wt.HANDLE),
    ]


def _shell32():
    dll = ctypes.WinDLL("shell32", use_last_error=True)
    dll.ShellExecuteW.argtypes = [
        wt.HWND, wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_int,
    ]
    dll.ShellExecuteW.restype = ctypes.c_ssize_t
    dll.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    dll.ShellExecuteExW.restype = wt.BOOL
    return dll


def _kernel32():
    dll = ctypes.WinDLL("kernel32", use_last_error=True)
    dll.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    dll.WaitForSingleObject.restype = wt.DWORD
    dll.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    dll.GetExitCodeProcess.restype = wt.BOOL
    dll.CloseHandle.argtypes = [wt.HANDLE]
    dll.CloseHandle.restype = wt.BOOL
    dll.GetFileAttributesW.argtypes = [wt.LPCWSTR]
    dll.GetFileAttributesW.restype = wt.DWORD
    dll.LocalFree.argtypes = [ctypes.c_void_p]
    dll.LocalFree.restype = ctypes.c_void_p
    return dll


def _advapi32():
    dll = ctypes.WinDLL("advapi32", use_last_error=True)
    dll.GetNamedSecurityInfoW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        wt.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    dll.GetNamedSecurityInfoW.restype = wt.DWORD
    dll.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    dll.ConvertSidToStringSidW.restype = wt.BOOL
    return dll


def _is_reparse_point(path):
    if not is_abs_path(path):
        return True
    try:
        if os.path.islink(path):
            return True
        attrs = _kernel32().GetFileAttributesW(path)
        if attrs == INVALID_FILE_ATTRIBUTES:
            return True
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def get_file_owner_sid(path):
    """查询文件或目录的 NTFS 所有者 SID 字符串（如 S-1-5-21-...）。"""
    if not is_abs_path(path):
        return None
    adv = _advapi32()
    k32 = _kernel32()
    p_sid = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    err = adv.GetNamedSecurityInfoW(
        path,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION,
        ctypes.byref(p_sid),
        None,
        None,
        None,
        ctypes.byref(p_sd),
    )
    if err != 0 or not p_sid.value:
        if p_sd.value:
            k32.LocalFree(p_sd)
        return None
    str_ptr = ctypes.c_void_p()
    try:
        if not adv.ConvertSidToStringSidW(p_sid, ctypes.byref(str_ptr)) or not str_ptr.value:
            return None
        return ctypes.wstring_at(str_ptr.value)
    finally:
        if str_ptr.value:
            k32.LocalFree(str_ptr)
        if p_sd.value:
            k32.LocalFree(p_sd)


def list_user_profiles(*, root_key=winreg.HKEY_LOCAL_MACHINE):
    """从管理员受保护的 ProfileList 枚举 {norm_profile_dir: sid_str}。"""
    out = {}
    flags = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    try:
        root = winreg.OpenKey(root_key, _PROFILE_LIST_KEY, 0, flags)
    except OSError:
        return out
    try:
        i = 0
        while True:
            try:
                sid = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            if not sid.upper().startswith("S-1-5-21-"):
                continue
            try:
                sub = winreg.OpenKey(root, sid, 0, flags)
            except OSError:
                continue
            try:
                img_path, _t = winreg.QueryValueEx(sub, "ProfileImagePath")
            except OSError:
                continue
            finally:
                winreg.CloseKey(sub)
            expanded = expand_icon_path(img_path)
            if is_abs_path(expanded) and os.path.isdir(expanded):
                out[os.path.normcase(os.path.realpath(expanded))] = sid.upper()
    finally:
        winreg.CloseKey(root)
    return out


def _resolve_ots_app_dir(
    pf,
    *,
    profile_map=None,
    owner_sid_fn=None,
    is_reparse_fn=None,
):
    """Over-the-Shoulder UAC 校验：确认载荷位于已注册用户的真实数据目录且所有者 SID 匹配。"""
    if not is_abs_path(pf) or not os.path.isfile(pf):
        return None
    if not _ELEV_FILENAME_RE.match(os.path.basename(pf)):
        return None
    reparse_check = is_reparse_fn or _is_reparse_point
    if reparse_check(pf):
        return None

    real_pf = os.path.realpath(pf)
    cand_dir = os.path.dirname(real_pf)
    if not os.path.isdir(cand_dir) or reparse_check(cand_dir):
        return None

    cand_norm = os.path.normcase(os.path.realpath(cand_dir))
    profiles = list_user_profiles() if profile_map is None else profile_map
    expected_sid = None
    for prof_dir, sid in profiles.items():
        target = os.path.normcase(os.path.join(prof_dir, "AppData", "Local", "ImeIconTool"))
        if cand_norm == target:
            expected_sid = sid.upper()
            break
    if not expected_sid:
        return None

    get_owner = owner_sid_fn or get_file_owner_sid
    dir_owner = get_owner(cand_dir)
    file_owner = get_owner(real_pf)
    if not dir_owner or not file_owner:
        return None
    allowed_owners = {expected_sid} | TRUSTED_ADMIN_SIDS
    if dir_owner.upper() not in allowed_owners or file_owner.upper() not in allowed_owners:
        return None
    return os.path.realpath(cand_dir)


def restart_ctfmon():
    """固定解析 System32\\taskkill.exe 与 ctfmon.exe 重启输入法宿主，绝不碰 explorer。"""
    taskkill_exe = resolve_system_exe("taskkill.exe")
    ctfmon_exe = resolve_system_exe("ctfmon.exe")
    if not os.path.isfile(taskkill_exe) or not os.path.isfile(ctfmon_exe):
        return False, "系统目录缺少 taskkill.exe 或 ctfmon.exe，请改用注销后重登刷新。"

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        rc = subprocess.run(
            [taskkill_exe, "/f", "/im", "ctfmon.exe"],
            capture_output=True,
            creationflags=creationflags,
            timeout=10,
        ).returncode
    except (OSError, subprocess.SubprocessError) as e:
        return False, "结束旧 ctfmon.exe 进程失败：%s" % e

    time.sleep(1)
    try:
        sh_rc = _shell32().ShellExecuteW(
            None, "open", ctfmon_exe, None, os.path.dirname(ctfmon_exe), 0
        )
    except OSError as e:
        return False, "启动 ctfmon.exe 失败：%s" % e

    if sh_rc <= 32:
        return False, "启动 ctfmon.exe 失败（ShellExecuteW 返回 %d），请注销后重新登录。" % sh_rc

    msg = (
        "已重启输入法宿主，请查看任务栏。"
        if rc == 0
        else "输入法宿主未在运行（已拉起新进程），请查看任务栏。"
    )
    return True, msg + " 若仍未变化，请注销后重新登录。"
