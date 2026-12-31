# -*- coding: utf-8 -*-
"""字体探测、图标渲染、宿主 DLL 生命周期与文件结构校验模块。"""
import ctypes
import ctypes.wintypes as wt
import hashlib
import io
import os
import struct

from ime_core import (
    APP_DIR,
    DEFAULT_STYLE,
    ICON_STYLES,
    SIZES,
    _atomic_write_bytes,
    ensure_app_dir,
    is_abs_path,
    is_within,
    profile_hash,
)

# 字体家族白名单：只列本机常见系统字体，按实际存在的字重文件动态联动
FONT_FAMILIES = [
    ("微软雅黑", {
        "常规": (r"C:\Windows\Fonts\msyh.ttc", 0),
        "细体": (r"C:\Windows\Fonts\msyhl.ttc", 0),
        "加粗": (r"C:\Windows\Fonts\msyhbd.ttc", 0),
    }),
    ("微软雅黑 UI", {
        "常规": (r"C:\Windows\Fonts\msyh.ttc", 1),
        "细体": (r"C:\Windows\Fonts\msyhl.ttc", 1),
        "加粗": (r"C:\Windows\Fonts\msyhbd.ttc", 1),
    }),
    ("等线", {
        "常规": (r"C:\Windows\Fonts\Deng.ttf", 0),
        "细体": (r"C:\Windows\Fonts\Dengl.ttf", 0),
        "加粗": (r"C:\Windows\Fonts\Dengb.ttf", 0),
    }),
    ("黑体", {
        "常规": (r"C:\Windows\Fonts\simhei.ttf", 0),
    }),
    ("宋体", {
        "常规": (r"C:\Windows\Fonts\simsun.ttc", 0),
    }),
]

# 英文 Windows（如 GitHub Actions windows-latest）未装中文字体时的兜底字体
FALLBACK_FONT_FAMILIES = [
    ("Segoe UI", {
        "常规": (r"C:\Windows\Fonts\segoeui.ttf", 0),
        "细体": (r"C:\Windows\Fonts\segoeuil.ttf", 0),
        "加粗": (r"C:\Windows\Fonts\segoeuib.ttf", 0),
    }),
    ("Arial", {
        "常规": (r"C:\Windows\Fonts\arial.ttf", 0),
        "加粗": (r"C:\Windows\Fonts\arialbd.ttf", 0),
    }),
    ("Tahoma", {
        "常规": (r"C:\Windows\Fonts\tahoma.ttf", 0),
        "加粗": (r"C:\Windows\Fonts\tahomabd.ttf", 0),
    }),
]

_FONT_CACHE = {}


def available_font_families(exists_fn=None):
    """返回本机实际存在的字体家族及其可用字重：[(family_name, {weight: (path, idx)})]。"""
    exists = exists_fn or os.path.exists

    def _collect(candidates):
        res = []
        for family_name, weights in candidates:
            avail = {
                w: (path, idx)
                for w, (path, idx) in weights.items()
                if exists(path)
            }
            if avail:
                res.append((family_name, avail))
        return res

    out = _collect(FONT_FAMILIES)
    if out:
        return out
    fb = _collect(FALLBACK_FONT_FAMILIES)
    if fb:
        return fb
    return [("Segoe UI", {"常规": (r"C:\Windows\Fonts\segoeui.ttf", 0)})]


def available_fonts():
    """兼容接口：返回 [(family_name, path, idx)]。"""
    out = []
    for family_name, weights in available_font_families():
        path, idx = weights.get("常规") or next(iter(weights.values()))
        out.append((family_name, path, idx))
    return out


def _cached_font(font_path, font_index, fpx):
    from PIL import ImageFont

    key = (font_path, font_index, fpx)
    f = _FONT_CACHE.get(key)
    if f is None:
        if len(_FONT_CACHE) >= 256:
            _FONT_CACHE.clear()
        f = ImageFont.truetype(font_path, fpx, index=font_index)
        _FONT_CACHE[key] = f
    return f


def render_ico(char, font_path, font_index, ratio, sizes=SIZES, style=DEFAULT_STYLE):
    """把单个字符按指定样式预设渲染为多尺寸 ICO 字节流（二分求字号 + 字体缓存）。"""
    if style not in ICON_STYLES:
        raise ValueError("不支持的图标样式：%s" % style)

    from PIL import Image, ImageDraw

    has_badge = style in ("白底黑字", "黑底白字")
    if style == "白底黑字":
        badge_fill = (255, 255, 255, 255)
        badge_outline = (195, 195, 195, 255)
        glyph_fill = (17, 17, 17, 255)
    elif style == "黑底白字":
        badge_fill = (32, 32, 32, 255)
        badge_outline = (96, 96, 96, 255)
        glyph_fill = (255, 255, 255, 255)
    elif style == "透明底黑字":
        badge_fill = badge_outline = None
        glyph_fill = (0, 0, 0, 255)
    else:  # 透明底白字
        badge_fill = badge_outline = None
        glyph_fill = (255, 255, 255, 255)

    imgs = []
    for s in sizes:
        im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        if has_badge:
            radius = max(2, round(s * 0.16))
            bw = max(1, round(s / 32))
            d.rounded_rectangle(
                (0, 0, s - 1, s - 1),
                radius=radius,
                fill=badge_fill,
                outline=badge_outline,
                width=bw,
            )
            avail = max(4, int(s * ratio * 0.84))
        else:
            avail = max(4, int(s * ratio))

        lo, hi = 5, max(6, int(s * 1.25))
        best = lo
        while lo <= hi:
            mid = (lo + hi) // 2
            f = _cached_font(font_path, font_index, mid)
            b = d.textbbox((0, 0), char, font=f)
            if (b[2] - b[0]) <= avail and (b[3] - b[1]) <= avail:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1

        f = _cached_font(font_path, font_index, best)
        b = d.textbbox((0, 0), char, font=f)
        d.text(
            ((s - (b[2] - b[0])) // 2 - b[0], (s - (b[3] - b[1])) // 2 - b[1]),
            char,
            font=f,
            fill=glyph_fill,
        )
        imgs.append(im)

    order = sorted(range(len(imgs)), key=lambda i: imgs[i].size[0])
    buf = io.BytesIO()
    imgs[order[-1]].save(
        buf,
        format="ICO",
        sizes=[im.size for im in imgs],
        append_images=[imgs[i] for i in order[:-1]],
    )
    return buf.getvalue()


def verify_host_dll(path):
    """返回 (ok, 说明)。静态 PE 不变量 + Windows ExtractIconExW 双重判据。"""
    import peicon

    if not is_abs_path(path):
        return False, "宿主文件路径必须是绝对路径"
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return False, "无法读取文件：%s" % e
    ok, msgs = peicon.check_pe(data)
    if not ok:
        return False, "；".join(m for m in msgs if m.startswith("FAIL"))

    shell = ctypes.WinDLL("shell32", use_last_error=True)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell.ExtractIconExW.argtypes = [
        wt.LPCWSTR,
        ctypes.c_int,
        ctypes.POINTER(wt.HICON),
        ctypes.POINTER(wt.HICON),
        ctypes.c_uint,
    ]
    shell.ExtractIconExW.restype = ctypes.c_uint
    user32.DestroyIcon.argtypes = [wt.HICON]
    user32.DestroyIcon.restype = wt.BOOL

    n = shell.ExtractIconExW(path, -1, None, None, 0)
    if n != 1:
        return False, "系统识别到的图标组数量为 %d，应为 1" % n
    h = wt.HICON()
    try:
        got = shell.ExtractIconExW(path, 0, ctypes.byref(h), None, 1)
        if got != 1 or not h.value:
            return False, "系统无法解析该图标的图像数据"
    finally:
        if h.value:
            user32.DestroyIcon(h)
    return True, "结构校验与系统解析均通过"


def verify_restore_target_file(path):
    """校验还原目标文件为绝对路径且为磁盘上存在的合法 PE（DLL/EXE）或 ICO 文件。"""
    if not is_abs_path(path):
        return False, "目标路径必须是绝对路径"
    if not os.path.isfile(path):
        return False, "文件不存在"
    try:
        file_size = os.path.getsize(path)
        with open(path, "rb") as f:
            hdr = f.read(64)
            if len(hdr) >= 6 and hdr[:4] == b"\x00\x00\x01\x00":
                cnt = struct.unpack_from("<H", hdr, 4)[0]
                if cnt >= 1 and file_size >= 6 + cnt * 16:
                    return True, "有效的 ICO 文件（%d 个图标）" % cnt
            if len(hdr) >= 0x40 and hdr[:2] == b"MZ":
                e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
                if e_lfanew >= 0x40 and e_lfanew + 24 <= file_size:
                    f.seek(e_lfanew)
                    if f.read(4) == b"PE\x00\x00":
                        return True, "有效的 PE 文件"
    except OSError as e:
        return False, "无法读取文件：%s" % e
    return False, "目标文件既不是有效的 PE 文件也不是有效的 ICO 文件"


def prepare_host_dll(profile_path, ico_bytes, dll_bytes, app_dir=None):
    """按输入法剖面与内容哈希生成版本化宿主 DLL，避免多输入法覆盖与文件占用锁死。"""
    base = os.path.realpath(ensure_app_dir(app_dir))
    ph = profile_hash(profile_path)
    ch = hashlib.sha256(ico_bytes).hexdigest()[:8]
    candidates = [os.path.join(base, "icon_%s_%s.dll" % (ph, ch))]
    candidates.extend(
        os.path.join(base, "icon_%s_%s_%d.dll" % (ph, ch, n))
        for n in range(1, 100)
    )

    for cand in candidates:
        if not is_within(cand, base):
            raise ValueError("生成路径未收敛在数据目录内")
        if os.path.exists(cand):
            try:
                with open(cand, "rb") as f:
                    existing = f.read()
                if existing == dll_bytes:
                    ok, _why = verify_host_dll(cand)
                    if ok:
                        return os.path.realpath(cand)
            except OSError:
                pass
            continue
        try:
            _atomic_write_bytes(cand, dll_bytes)
        except OSError:
            continue
        ok, why = verify_host_dll(cand)
        if not ok:
            try:
                os.remove(cand)
            except OSError:
                pass
            raise ValueError(why)
        return os.path.realpath(cand)

    raise RuntimeError("无法生成可用的图标宿主文件（候选文件名已用尽）")


def cleanup_unused_dlls(active_paths, app_dir=None, *, allow_empty=False):
    """尽最大努力清理数据目录内不再被注册表引用的旧宿主 DLL。

    默认在 active_paths 为空时拒绝删除（防止注册表瞬时枚举失败误删活跃 DLL）。
    """
    base = app_dir or APP_DIR
    if not os.path.isdir(base):
        return 0
    active_norm = {
        os.path.normcase(os.path.realpath(p))
        for p in (active_paths or ())
        if is_abs_path(p)
    }
    if not active_norm and not allow_empty:
        return 0

    removed = 0
    try:
        entries = list(os.scandir(base))
    except OSError:
        return 0
    for entry in entries:
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue
        low = entry.name.lower()
        if not (low == "iconhost.dll" or (low.startswith("icon_") and low.endswith(".dll"))):
            continue
        if not is_within(entry.path, base):
            continue
        try:
            real_norm = os.path.normcase(os.path.realpath(entry.path))
        except OSError:
            continue
        if real_norm in active_norm:
            continue
        try:
            os.remove(entry.path)
            removed += 1
        except OSError:
            pass
    return removed
