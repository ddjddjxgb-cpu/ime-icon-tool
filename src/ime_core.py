# -*- coding: utf-8 -*-
"""核心常量、路径收敛、原子写入与注册表操作模块。"""
import ctypes
import hashlib
import json
import os
import secrets
import tempfile
import unicodedata
import winreg

APP_NAME = "输入法任务栏图标工具"
APP_DIR = os.path.join(
    os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
    "ImeIconTool",
)
LOG_TXT = os.path.join(APP_DIR, "diagnostics.txt")

TIP_ROOT = r"SOFTWARE\Microsoft\CTF\TIP"
SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]

ICON_STYLES = ["白底黑字", "黑底白字", "透明底黑字", "透明底白字"]
DEFAULT_STYLE = "白底黑字"
WEIGHTS = ["常规", "细体", "加粗"]
BAD_CHARS = set('\\/:*?"<>|')

MAX_DWORD = 0xFFFFFFFF
MIN_SIGNED_INT32 = -0x80000000

REG_TYPE_MAP = {
    "REG_SZ": winreg.REG_SZ,
    "REG_EXPAND_SZ": winreg.REG_EXPAND_SZ,
}


def enable_dpi_awareness():
    """声明进程 DPI 感知，避免高分屏下字体发虚与尺寸计算失准。"""
    try:
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
        return
    except Exception:
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def ensure_app_dir(app_dir=None):
    target = app_dir or APP_DIR
    os.makedirs(target, exist_ok=True)
    return target


def is_abs_path(path):
    """校验 path 是非空、无空字节的严格绝对路径（在 Windows 上排除盘符相对路径）。"""
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        return False
    cleaned = path.strip()
    if not os.path.isabs(cleaned):
        return False
    if os.name == "nt" and not os.path.splitdrive(cleaned)[0]:
        return False
    return True


def is_within(child, parent):
    """路径收敛判据：child 必须是绝对路径且严格位于绝对目录 parent 之内。"""
    if not is_abs_path(child) or not is_abs_path(parent):
        return False
    try:
        c = os.path.normcase(os.path.realpath(child))
        p = os.path.normcase(os.path.realpath(parent))
    except (OSError, ValueError):
        return False
    if not p.endswith(os.sep):
        p += os.sep
    return c.startswith(p) and c != p.rstrip(os.sep)


def resolve_system_exe(exe_name):
    """固定解析 %SystemRoot%\\System32\\<exe_name>，避免 CWD/PATH 劫持。"""
    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if not is_abs_path(sys_root):
        sys_root = r"C:\Windows"
    return os.path.normpath(os.path.join(sys_root, "System32", exe_name))


def normalize_reg_type(t):
    """把注册表值类型统一标准化为 'REG_SZ' / 'REG_EXPAND_SZ'。"""
    if isinstance(t, bool):
        return None
    if t == winreg.REG_SZ:
        return "REG_SZ"
    if t == winreg.REG_EXPAND_SZ:
        return "REG_EXPAND_SZ"
    if isinstance(t, str):
        norm = t.strip().upper().replace("-", "_")
        if norm in ("REG_SZ", "REG_EXPAND_SZ"):
            return norm
    return None


def reg_value_type_name(t):
    norm = normalize_reg_type(t)
    if norm:
        return norm
    if t == winreg.REG_DWORD or t == "REG_DWORD":
        return "REG_DWORD"
    return str(t)


def strip_path_quotes(path):
    """剥离路径首尾空白与成对引号（兼容 COM InprocServer32 带引号路径）。"""
    if not isinstance(path, str):
        return path
    s = path.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()
    return s


def expand_icon_path(icon):
    if not isinstance(icon, str):
        return icon
    cleaned = strip_path_quotes(icon)
    return os.path.expandvars(cleaned) if "%" in cleaned else cleaned


def validate_char(ch):
    """字符输入校验：恰好 1 个可见字符，拒绝路径分隔符、控制符、空白与零宽格式符。"""
    if ch is None or not isinstance(ch, str):
        return False, "请输入一个字符"
    if len(ch) != 1:
        return False, "只能输入 1 个字符（当前 %d 个）" % len(ch)
    cat = unicodedata.category(ch)
    if (
        ch in BAD_CHARS
        or ch.isspace()
        or ord(ch) < 32
        or ord(ch) == 127
        or cat.startswith("C")
        or cat.startswith("Z")
    ):
        return False, "这个字符不能用作图标，请换一个"
    return True, ""


def profile_hash(profile_path):
    """生成输入法剖面的稳定短哈希，用于隔离多个输入法的宿主 DLL。"""
    return hashlib.sha256(profile_path.lower().encode("utf-8")).hexdigest()[:10]


def _is_valid_tip_profile(prof):
    return (
        isinstance(prof, str)
        and prof.startswith("SOFTWARE\\Microsoft\\CTF\\TIP\\")
        and "\\LanguageProfile\\" in prof
        and ".." not in prof
    )


def _checked_iconindex(payload, *, allow_negative=False, max_value=MAX_DWORD):
    """校验载荷里的 iconindex：排除 bool，默认放行完整无符号 32 位 REG_DWORD。

    - 缺省键按 0；显式 None 返回 None。
    - allow_negative=True 时，把合法有符号 32 位负数归一化为 idx & 0xFFFFFFFF（导入兼容）。
    - max_value=0 用于写入宿主 DLL 场景，强制 idx == 0。
    """
    if not isinstance(payload, dict):
        return None
    idx = payload.get("iconindex", 0)
    if isinstance(idx, bool) or not isinstance(idx, int):
        return None
    if allow_negative and MIN_SIGNED_INT32 <= idx < 0:
        idx = idx & MAX_DWORD
    if not (0 <= idx <= max_value):
        return None
    return idx


def _atomic_write_bytes(path, data):
    """唯一临时文件 + fsync + os.replace 原子写入字节流。"""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    base = os.path.basename(path)
    tmp_name = ".%s.%d.%s.tmp" % (base, os.getpid(), secrets.token_hex(6))
    tmp_path = os.path.join(parent, tmp_name)
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise


def _atomic_write_json(path, obj):
    raw = json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")
    _atomic_write_bytes(path, raw)


def _read_json_file(path):
    """使用 utf-8-sig 读取 JSON 文件，兼容带 BOM 的记事本/PowerShell 导出文件。"""
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def enum_imes(*, root_key=winreg.HKEY_LOCAL_MACHINE, tip_root=TIP_ROOT):
    """列出声明了 IconFile 的 TSF 输入法剖面。"""
    res = []
    flags = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    try:
        root = winreg.OpenKey(root_key, tip_root, 0, flags)
    except OSError:
        return res
    try:
        i = 0
        while True:
            try:
                clsid = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            lp = tip_root + "\\" + clsid + "\\LanguageProfile"
            try:
                k_lp = winreg.OpenKey(root_key, lp, 0, flags)
            except OSError:
                continue
            try:
                j = 0
                while True:
                    try:
                        lang = winreg.EnumKey(k_lp, j)
                    except OSError:
                        break
                    j += 1
                    base = lp + "\\" + lang
                    try:
                        k_p = winreg.OpenKey(root_key, base, 0, flags)
                    except OSError:
                        continue
                    try:
                        m = 0
                        while True:
                            try:
                                guid = winreg.EnumKey(k_p, m)
                            except OSError:
                                break
                            m += 1
                            full = base + "\\" + guid
                            info = _read_profile(full, flags, root_key=root_key)
                            if info:
                                res.append((
                                    info["desc"] or "(未命名)",
                                    full,
                                    info["iconfile"],
                                    info["icontype"],
                                    info["iconindex"],
                                ))
                    finally:
                        winreg.CloseKey(k_p)
            finally:
                winreg.CloseKey(k_lp)
    finally:
        winreg.CloseKey(root)
    res.sort(key=lambda r: r[0])
    return res


def _read_profile(full, flags=None, *, root_key=winreg.HKEY_LOCAL_MACHINE):
    if flags is None:
        flags = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    try:
        k = winreg.OpenKey(root_key, full, 0, flags)
    except OSError:
        return None
    try:
        def q(n):
            try:
                return winreg.QueryValueEx(k, n)
            except OSError:
                return None, None

        desc, _ = q("Description")
        icon, itype = q("IconFile")
        if not icon:
            return None
        idx, _ = q("IconIndex")
        return dict(desc=desc, iconfile=icon, icontype=itype, iconindex=idx)
    finally:
        winreg.CloseKey(k)


def _write_profile_icon(
    prof,
    value,
    reg_type_int,
    idx,
    *,
    root_key=winreg.HKEY_LOCAL_MACHINE,
    set_value_fn=None,
):
    """统一成对写入 IconFile 与 IconIndex；第二步失败时自动回滚 IconFile。"""
    setter = set_value_fn or winreg.SetValueEx
    flags = winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
    try:
        k = winreg.OpenKey(root_key, prof, 0, flags)
    except OSError:
        return 7
    try:
        had_old = False
        old_val = None
        old_type = None
        try:
            old_val, old_type = winreg.QueryValueEx(k, "IconFile")
            had_old = True
        except FileNotFoundError:
            had_old = False
        except OSError:
            return 7

        try:
            setter(k, "IconFile", 0, reg_type_int, value)
        except OSError:
            return 7

        try:
            setter(k, "IconIndex", 0, winreg.REG_DWORD, idx)
        except OSError:
            try:
                if had_old:
                    winreg.SetValueEx(k, "IconFile", 0, old_type, old_val)
                else:
                    winreg.DeleteValue(k, "IconFile")
            except OSError:
                pass
            return 7
        return 0
    finally:
        winreg.CloseKey(k)


def find_fallback_icon(profile_path, *, root_key=winreg.HKEY_LOCAL_MACHINE):
    """备份目标不存在时的兜底还原值：从 COM InprocServer32 推导输入法主模块。"""
    if not isinstance(profile_path, str):
        return None
    parts = profile_path.split("\\")
    try:
        clsid = parts[parts.index("TIP") + 1]
    except (ValueError, IndexError):
        return None
    for base in (r"SOFTWARE\Classes\CLSID", r"SOFTWARE\Classes\WOW6432Node\CLSID"):
        key = base + "\\" + clsid + "\\InprocServer32"
        for flags in (winreg.KEY_READ | winreg.KEY_WOW64_64KEY, winreg.KEY_READ):
            try:
                k = winreg.OpenKey(root_key, key, 0, flags)
            except OSError:
                continue
            try:
                v, _t = winreg.QueryValueEx(k, "")
            except OSError:
                continue
            finally:
                winreg.CloseKey(k)
            if not isinstance(v, str) or not v.strip():
                continue
            expanded = expand_icon_path(v)
            if is_abs_path(expanded) and os.path.isfile(expanded):
                return os.path.normpath(expanded)
    return None
