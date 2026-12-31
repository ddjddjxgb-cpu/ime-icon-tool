# -*- coding: utf-8 -*-
"""真机只读冒烟测试（带真实断言，使用 TemporaryDirectory 零污染）。

  1. 枚举本机 TSF 剖面并断言格式与 IconIndex 无符号 32 位范围
  2. 验证 find_fallback_icon 推导出的每个主模块均为绝对路径且通过 PE/ICO 校验
  3. 交叉核对样本确实来自 COM 标准注册位置（InprocServer32）
  4. 在 TemporaryDirectory 中端到端生成并校验宿主 DLL（绝不触碰 %LOCALAPPDATA%\\ImeIconTool）
  5. 运行无头 CLI --self-check
"""
import os
import sys
import tempfile
import winreg

from _harness import Runner, load_main_module


def main():
    m = load_main_module()
    import peicon

    r = Runner()

    r.section("1. 枚举本机 TSF 剖面（只读）")
    imes = m.enum_imes()
    print("  找到 %d 个声明了 IconFile 的剖面" % len(imes))
    r.check("至少枚举到 1 个 TSF 剖面", len(imes) >= 1, True)
    all_valid_fields = all(
        isinstance(prof, str)
        and m._is_valid_tip_profile(prof)
        and isinstance(icon, str)
        and bool(icon.strip())
        and (idx is None or (not isinstance(idx, bool) and isinstance(idx, int) and 0 <= idx <= m.MAX_DWORD))
        for _name, prof, icon, _itype, idx in imes
    )
    r.check("所有剖面的路径与 IconIndex(0..0xFFFFFFFF) 合法", all_valid_fields, True)
    neg_cnt = sum(1 for *_rest, idx in imes if isinstance(idx, int) and idx >= 0x80000000)
    print("  其中含负资源 ID（DWORD >= 0x80000000）的剖面：%d 个" % neg_cnt)

    r.section("2. 验证 find_fallback_icon（COM 主模块推导）")
    ok_cnt = 0
    bad_fallbacks = []
    sample = None
    for name, prof, _icon, _itype, _idx in imes:
        fb = m.find_fallback_icon(prof)
        if fb:
            ok_cnt += 1
            if sample is None:
                sample = (name, prof, fb)
            ok_pe, why_pe = m.verify_restore_target_file(fb)
            if not (m.is_abs_path(fb) and os.path.isfile(fb) and ok_pe):
                bad_fallbacks.append((name, fb, why_pe))
        status = "OK" if fb else "----"
        print("  [%s] %-28s -> %s" % (status, name[:28], fb or "(无独立主模块)"))
    print("  可推导出主模块的剖面：%d / %d" % (ok_cnt, len(imes)))
    r.check("所有推导出的主模块均为存在且合法的 PE/ICO 绝对路径", bad_fallbacks, [])

    r.section("3. 交叉核对 COM InprocServer32（只读）")
    if sample:
        name, prof, fb = sample
        clsid = prof.split("\\")[prof.split("\\").index("TIP") + 1]
        matched_raw = None
        for base in (r"SOFTWARE\Classes\CLSID", r"SOFTWARE\Classes\WOW6432Node\CLSID"):
            key = base + "\\" + clsid + "\\InprocServer32"
            for flags in (winreg.KEY_READ | winreg.KEY_WOW64_64KEY, winreg.KEY_READ):
                try:
                    k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, flags)
                except OSError:
                    continue
                try:
                    v, _t = winreg.QueryValueEx(k, "")
                except OSError:
                    continue
                finally:
                    winreg.CloseKey(k)
                if isinstance(v, str) and v.strip():
                    matched_raw = v
                    break
            if matched_raw:
                break
        print("  样本剖面：%s -> %s" % (name, matched_raw))
        r.check("COM 注册表值与 find_fallback_icon 推导一致",
                bool(matched_raw) and os.path.normcase(os.path.normpath(m.expand_icon_path(matched_raw))) == os.path.normcase(fb),
                True)
    else:
        print("  当前环境无独立 COM InprocServer32 样本，跳过交叉核对")

    r.section("4. TemporaryDirectory 端到端构造 + 校验宿主 DLL（零污染）")
    fonts = m.available_fonts()
    r.check("至少存在 1 个可用渲染字体", len(fonts) >= 1, True)
    ico = m.render_ico("A", fonts[0][1], fonts[0][2], 0.86)
    dll = peicon.build_icon_dll(ico)
    r.check("生成非空 ICO 与 DLL 字节流", len(ico) > 0 and len(dll) > 0, True)
    with tempfile.TemporaryDirectory() as td:
        tmp_dll = os.path.join(td, "_smoke.dll")
        with open(tmp_dll, "wb") as f:
            f.write(dll)
        ok, why = m.verify_host_dll(tmp_dll)
        r.check("临时目录宿主 DLL 通过 PE + ExtractIconExW 双重校验", ok, True, why)

    r.section("5. 无头 CLI 自检")
    r.check("handle_cli --self-check 返回 0", m.handle_cli(["ImeIconTool.exe", "--self-check"]), 0)

    return r.finish()


if __name__ == "__main__":
    sys.exit(main())
