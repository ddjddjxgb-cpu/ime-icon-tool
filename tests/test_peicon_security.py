# -*- coding: utf-8 -*-
"""图标渲染样式、字体回退与 peicon.py 对抗样本安全测试。"""
import io
import os
import struct
import sys
import tempfile

from _harness import Runner, load_main_module


def _extract_32_rgba(ico_bytes):
    from PIL import Image
    _, _, cnt = struct.unpack_from("<HHH", ico_bytes, 0)
    for i in range(cnt):
        w, h, _cc, _r, _p, _b, nb, off = struct.unpack_from("<BBBBHHII", ico_bytes, 6 + i * 16)
        if w == 32 and h == 32:
            return Image.open(io.BytesIO(ico_bytes[off:off + nb])).convert("RGBA")
    return None


def _pe_offsets(dll_bytes):
    e_lfanew = struct.unpack_from("<I", dll_bytes, 0x3C)[0]
    coff = e_lfanew + 4
    opt_size = struct.unpack_from("<H", dll_bytes, coff + 16)[0]
    opt = coff + 20
    sec = opt + opt_size
    s_vsize, s_rva, s_raw, s_ptr = struct.unpack_from("<IIII", dll_bytes, sec + 8)
    return dict(
        e_lfanew=e_lfanew, coff=coff, opt=opt, opt_size=opt_size,
        sec=sec, s_vsize=s_vsize, s_rva=s_rva, s_raw=s_raw, s_ptr=s_ptr,
    )


def run(r: Runner):
    m = load_main_module()
    import peicon

    r.section("A. 四种图标样式预设（像素语义 + PE/ExtractIconEx 校验）")
    fp, fi = m.available_fonts()[0][1], m.available_fonts()[0][2]
    with tempfile.TemporaryDirectory() as td:
        for st in m.ICON_STYLES:
            ico_st = m.render_ico("中", fp, fi, 0.86, sizes=[16, 32], style=st)
            im32 = _extract_32_rgba(ico_st)
            pixels = (
                list(im32.get_flattened_data() if hasattr(im32, "get_flattened_data") else im32.getdata())
                if im32 else []
            )
            dll_st = peicon.build_icon_dll(ico_st)
            out_st = os.path.join(td, "style_%s.dll" % m.profile_hash(st))
            with open(out_st, "wb") as f:
                f.write(dll_st)
            ok_st, why_st = m.verify_host_dll(out_st)
            r.check("样式 %s 生成的 DLL 通过校验" % st, ok_st, True, why_st)

            if st == "白底黑字":
                has_bg = any(a == 255 and r_ > 240 and g_ > 240 and b_ > 240 for r_, g_, b_, a in pixels)
                has_fg = any(a == 255 and r_ < 40 and g_ < 40 and b_ < 40 for r_, g_, b_, a in pixels)
                r.check("样式 白底黑字 含白底与黑字像素", has_bg and has_fg, True)
            elif st == "黑底白字":
                has_bg = any(a == 255 and r_ < 45 and g_ < 45 and b_ < 45 for r_, g_, b_, a in pixels)
                has_fg = any(a == 255 and r_ > 235 and g_ > 235 and b_ > 235 for r_, g_, b_, a in pixels)
                r.check("样式 黑底白字 含黑底与白字像素", has_bg and has_fg, True)
            elif st == "透明底黑字":
                has_tr = im32.getpixel((0, 0))[3] == 0
                has_fg = any(a == 255 and r_ < 40 and g_ < 40 and b_ < 40 for r_, g_, b_, a in pixels)
                r.check("样式 透明底黑字 含透明角与黑字", has_tr and has_fg, True)
            elif st == "透明底白字":
                has_tr = im32.getpixel((0, 0))[3] == 0
                has_fg = any(a == 255 and r_ > 235 and g_ > 235 and b_ > 235 for r_, g_, b_, a in pixels)
                r.check("样式 透明底白字 含透明角与白字", has_tr and has_fg, True)

    try:
        m.render_ico("中", fp, fi, 0.86, style="不存在的样式")
        bad_style_rejected = False
    except ValueError:
        bad_style_rejected = True
    r.check("拒绝未知图标样式", bad_style_rejected, True)

    r.section("B. 字体家族与无中文字体英文兜底")
    fams = m.available_font_families()
    r.check("至少存在 1 个可用字体家族", len(fams) >= 1, True)
    all_exist = all(os.path.exists(p) for _f, wm in fams for p, _i in wm.values())
    r.check("返回的字重文件全部真实存在", all_exist, True)

    zh_paths = {os.path.normcase(p) for _f, wm in m.FONT_FAMILIES for p, _i in wm.values()}
    fb_fams = m.available_font_families(
        exists_fn=lambda p: (os.path.normcase(p) not in zh_paths) and os.path.exists(p)
    )
    r.check("无中文字体时回退英文系统字体",
            len(fb_fams) >= 1 and fb_fams[0][0] in ("Segoe UI", "Arial", "Tahoma"), True)
    fb_fp, fb_fi = (fb_fams[0][1].get("常规") or next(iter(fb_fams[0][1].values())))
    with tempfile.TemporaryDirectory() as td_fb:
        ico_fb = m.render_ico("A", fb_fp, fb_fi, 0.86)
        p_fb = os.path.join(td_fb, "_fb.dll")
        with open(p_fb, "wb") as f:
            f.write(peicon.build_icon_dll(ico_fb))
        ok_fb, why_fb = m.verify_host_dll(p_fb)
        r.check("回退英文字体生成的 DLL 通过校验", ok_fb, True, why_fb)

    r.section("C. peicon.check_pe 对抗样本测试（P1-3：永不抛 struct.error）")
    base_ico = m.render_ico("测", fp, fi, 0.86, sizes=[16, 32])
    valid_dll = peicon.build_icon_dll(base_ico)
    off = _pe_offsets(valid_dll)

    ok_good, _msgs = peicon.check_pe(valid_dll)
    r.check("正常纯资源 DLL 静态校验通过", ok_good, True)

    # 1. 68 字节截断 PE（MZ + e_lfanew=64 + PE\x00\x00）
    trunc68 = bytearray(68)
    trunc68[0:2] = b"MZ"
    struct.pack_into("<I", trunc68, 0x3C, 64)
    trunc68[64:68] = b"PE\x00\x00"
    try:
        ok68, msgs68 = peicon.check_pe(bytes(trunc68))
        r.check("68B 截断 PE 拒绝且不抛 struct.error", ok68, False, msgs68[-1] if msgs68 else "")
    except Exception as e:
        r.check("68B 截断 PE 拒绝且不抛 struct.error", "EXC:%s" % type(e).__name__, False)

    # 2. 系统性截断扫描（0..400 全逐字节 + 其余抽样），永不抛未捕获异常且全部返回 False
    crashed_at = None
    accepted_trunc = None
    probe_lens = list(range(0, min(400, len(valid_dll)))) + list(range(400, len(valid_dll), 17))
    for n in probe_lens:
        try:
            ok_t, _ = peicon.check_pe(valid_dll[:n])
            if ok_t:
                accepted_trunc = n
                break
        except Exception as e:
            crashed_at = (n, type(e).__name__)
            break
    r.check("全量截断前缀扫描 0 崩溃且全部拒绝", (crashed_at, accepted_trunc), (None, None))

    # 3. rva < s_rva 负偏移回绕攻击
    mut_neg = bytearray(valid_dll)
    struct.pack_into("<I", mut_neg, off["opt"] + 112 + 2 * 8, off["s_rva"] - 0x100)
    ok_neg, msgs_neg = peicon.check_pe(bytes(mut_neg))
    r.check("拒绝 rva < s_rva 负偏移回绕", ok_neg, False, msgs_neg[-1] if msgs_neg else "")

    # 4. 可执行节（IMAGE_SCN_MEM_EXECUTE）与代码节（IMAGE_SCN_CNT_CODE）
    mut_exec = bytearray(valid_dll)
    struct.pack_into("<I", mut_exec, off["sec"] + 36, 0x60000020)
    ok_exec, msgs_exec = peicon.check_pe(bytes(mut_exec))
    r.check("拒绝可执行/代码节 PE", ok_exec, False, msgs_exec[-1] if msgs_exec else "")

    # 5. OptionalHeader Magic != 0x20B (例如 PE32 0x10B)
    mut_magic = bytearray(valid_dll)
    struct.pack_into("<H", mut_magic, off["opt"], 0x10B)
    ok_magic, _ = peicon.check_pe(bytes(mut_magic))
    r.check("拒绝非 PE32+ Magic (0x10B)", ok_magic, False)

    # 6. AddressOfEntryPoint != 0
    mut_ep = bytearray(valid_dll)
    struct.pack_into("<I", mut_ep, off["opt"] + 16, 0x1000)
    ok_ep, _ = peicon.check_pe(bytes(mut_ep))
    r.check("拒绝非零 AddressOfEntryPoint", ok_ep, False)

    # 7. SizeOfCode != 0
    mut_code = bytearray(valid_dll)
    struct.pack_into("<I", mut_code, off["opt"] + 4, 0x200)
    ok_code, _ = peicon.check_pe(bytes(mut_code))
    r.check("拒绝非零 SizeOfCode", ok_code, False)

    # 8. NumberOfNamedEntries != 0
    mut_named = bytearray(valid_dll)
    struct.pack_into("<H", mut_named, off["s_ptr"] + 12, 1)
    ok_named, _ = peicon.check_pe(bytes(mut_named))
    r.check("拒绝 NumberOfNamedEntries != 0", ok_named, False)

    # 9. 导入表非零
    mut_imp = bytearray(valid_dll)
    struct.pack_into("<II", mut_imp, off["opt"] + 112 + 1 * 8, 0x1000, 0x40)
    ok_imp, _ = peicon.check_pe(bytes(mut_imp))
    r.check("拒绝含导入表的非纯资源 DLL", ok_imp, False)

    # 10. 越界资源目录子偏移
    mut_oob = bytearray(valid_dll)
    struct.pack_into("<I", mut_oob, off["s_ptr"] + 16 + 4, 0x8000FFFF)
    ok_oob, _ = peicon.check_pe(bytes(mut_oob))
    r.check("拒绝越界资源目录偏移且不抛异常", ok_oob, False)

    # 11. verify_host_dll 落盘校验拒绝非 PE / 68B 截断 PE
    with tempfile.TemporaryDirectory() as td:
        for fname, blob in (("bad.dll", b"NOT A PE" * 50), ("trunc68.dll", bytes(trunc68)), ("exec.dll", bytes(mut_exec))):
            p = os.path.join(td, fname)
            with open(p, "wb") as f:
                f.write(blob)
            ok_v, _ = m.verify_host_dll(p)
            r.check("verify_host_dll 拒绝 %s" % fname, ok_v, False)

    r.section("D. peicon.parse_ico / make_group_icon 放大与越界护栏（P2）")

    def _expect_val_err(label, fn):
        try:
            fn()
            r.check(label, "NO_ERROR", "ValueError")
        except ValueError:
            r.check(label, "ValueError", "ValueError")
        except Exception as e:
            r.check(label, type(e).__name__, "ValueError")

    # reserved != 0
    ico_rsv = struct.pack("<HHH", 1, 1, 1) + struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, 4, 22) + b"1234"
    _expect_val_err("parse_ico 拒绝 reserved != 0", lambda: peicon.parse_ico(ico_rsv))

    # nbytes == 0
    ico_zero = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, 0, 22) + b"1234"
    _expect_val_err("parse_ico 拒绝 nbytes == 0", lambda: peicon.parse_ico(ico_zero))

    # off < 6 + count * 16 (侵入目录头)
    ico_hdr_overlap = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, 4, 10) + b"1234"
    _expect_val_err("parse_ico 拒绝 off 侵入目录头", lambda: peicon.parse_ico(ico_hdr_overlap))

    # 切片放大攻击：50 个条目指向同一 1024 字节切片
    cnt_amp = 50
    dir_end = 6 + cnt_amp * 16
    amp_buf = bytearray(struct.pack("<HHH", 0, 1, cnt_amp))
    for _ in range(cnt_amp):
        amp_buf += struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, 1024, dir_end)
    amp_buf += b"\x89PNG" + b"\x00" * 1020
    _expect_val_err("parse_ico 拒绝重复切片放大攻击", lambda: peicon.parse_ico(bytes(amp_buf)))

    # 局部重叠切片
    dir_end2 = 6 + 2 * 16
    ov_buf = (
        struct.pack("<HHH", 0, 1, 2)
        + struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, 10, dir_end2)
        + struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, 10, dir_end2 + 5)
        + b"\x00" * 20
    )
    _expect_val_err("parse_ico 拒绝局部重叠切片", lambda: peicon.parse_ico(ov_buf))

    # first_icon_id + i > 65535
    entries = peicon.parse_ico(base_ico)
    _expect_val_err(
        "make_group_icon 拒绝 first_icon_id 溢出 65535",
        lambda: peicon.make_group_icon(entries, first_icon_id=65535),
    )


if __name__ == "__main__":
    runner = Runner()
    run(runner)
    sys.exit(runner.finish())
