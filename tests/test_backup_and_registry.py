# -*- coding: utf-8 -*-
"""备份持久化/损坏保护、DLL 清理安全护栏与隔离 HKCU 端到端回归测试。"""
import json
import os
import stat
import sys
import tempfile
import uuid
import winreg

from _harness import Runner, load_main_module

CLSID_A = "{11111111-1111-1111-1111-111111111111}"
CLSID_B = "{22222222-2222-2222-2222-222222222222}"
CLSID_C = "{33333333-3333-3333-3333-333333333333}"
PROF_A = r"SOFTWARE\Microsoft\CTF\TIP\%s\LanguageProfile\0x00000804\{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}" % CLSID_A
PROF_B = r"SOFTWARE\Microsoft\CTF\TIP\%s\LanguageProfile\0x00000804\{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}" % CLSID_B
PROF_C = r"SOFTWARE\Microsoft\CTF\TIP\%s\LanguageProfile\0x00000804\{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}" % CLSID_C
SYS_DLL = r"C:\Windows\System32\shell32.dll"
NEG_DWORD = 4294967285  # (-11) & 0xFFFFFFFF，对应真实 Windows TableTextService 负资源 ID


def _delete_reg_tree(root_hkey, sub_path):
    """递归删除临时测试注册表子树（仅用于 HKCU 测试沙箱键清理）。"""
    try:
        k = winreg.OpenKey(root_hkey, sub_path, 0, winreg.KEY_READ | winreg.KEY_WRITE)
    except FileNotFoundError:
        return
    try:
        children = []
        i = 0
        while True:
            try:
                children.append(winreg.EnumKey(k, i))
                i += 1
            except OSError:
                break
    finally:
        winreg.CloseKey(k)
    for child in children:
        _delete_reg_tree(root_hkey, sub_path + "\\" + child)
    winreg.DeleteKey(root_hkey, sub_path)


def run(r: Runner):
    m = load_main_module()
    import peicon

    fp, fi = m.available_fonts()[0][1], m.available_fonts()[0][2]

    r.section("A. 多输入法版本化 DLL 隔离与空枚举误删保护")
    with tempfile.TemporaryDirectory() as td:
        ico_a1 = m.render_ico("中", fp, fi, 0.86, style="白底黑字")
        ico_a2 = m.render_ico("拼", fp, fi, 0.86, style="白底黑字")
        ico_b1 = m.render_ico("五", fp, fi, 0.86, style="黑底白字")

        path_a1 = m.prepare_host_dll(PROF_A, ico_a1, peicon.build_icon_dll(ico_a1), app_dir=td)
        path_b1 = m.prepare_host_dll(PROF_B, ico_b1, peicon.build_icon_dll(ico_b1), app_dir=td)
        path_a1_reuse = m.prepare_host_dll(PROF_A, ico_a1, peicon.build_icon_dll(ico_a1), app_dir=td)
        path_a2 = m.prepare_host_dll(PROF_A, ico_a2, peicon.build_icon_dll(ico_a2), app_dir=td)

        r.check("不同输入法生成独立 DLL", path_a1 != path_b1, True)
        r.check("相同内容复用已校验 DLL", path_a1_reuse == path_a1, True)
        r.check("同输入法换字生成新版本文件", path_a2 != path_a1, True)
        r.check("新 DLL 收敛在数据目录内", m.is_within(path_a2, td), True)

        legacy_host = os.path.join(td, "iconhost.dll")
        with open(legacy_host, "wb") as f:
            f.write(b"stale")
        keep_json = os.path.join(td, "backups.json")
        with open(keep_json, "w", encoding="utf-8") as f:
            f.write("{}")

        # P2：空 active_paths 绝不能误删目录内活跃 DLL
        removed_empty = m.cleanup_unused_dlls([], app_dir=td)
        r.check("空枚举列表拒绝误删任何 DLL", removed_empty == 0 and os.path.exists(path_a2), True)

        removed = m.cleanup_unused_dlls([path_a2, path_b1], app_dir=td)
        r.check("正常清理未引用旧 DLL（删 2 个）", removed, 2)
        r.check("旧 DLL 与 iconhost.dll 已删", not os.path.exists(path_a1) and not os.path.exists(legacy_host), True)
        r.check("活跃 DLL 与 backups.json 完好", os.path.exists(path_a2) and os.path.exists(path_b1) and os.path.exists(keep_json), True)

    r.section("B. 备份闭环、P0-1 完整 DWORD、BOM 与 P0-2 故障/损坏保护")
    with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
        r_a = m.save_backup(PROF_A, SYS_DLL, 1, NEG_DWORD, app_dir=td1)
        r_b = m.save_backup(PROF_B, r"%SystemRoot%\System32\shell32.dll", 2, 0, app_dir=td1)
        r.check("整数 icontype=1 标准化为 REG_SZ", r_a["icontype"], "REG_SZ")
        r.check("整数 icontype=2 标准化为 REG_EXPAND_SZ", r_b["icontype"], "REG_EXPAND_SZ")
        r.check("save_backup 完整保留无符号 32 位 4294967285", r_a["iconindex"], NEG_DWORD)
        r.check("load_backup 读回 4294967285 未被清零", m.load_backup(PROF_A, app_dir=td1)["iconindex"], NEG_DWORD)

        # P0-1：禁止 save_backup 把越界或非法 IconIndex 静默改写为 0
        for bad_idx, label in ((-1, "负数 -1"), (0x100000000, "超 32 位"), (True, "bool"), ("3", "str")):
            try:
                m.save_backup(PROF_C, SYS_DLL, 1, bad_idx, app_dir=td1)
                raised = False
            except ValueError:
                raised = True
            r.check("save_backup 拒绝 %s（不静默清零）" % label, raised, True)

        # P0-3：save_backup 拒绝相对路径
        try:
            m.save_backup(PROF_C, "shell32.dll", 1, 0, app_dir=td1)
            rel_raised = False
        except ValueError:
            rel_raised = True
        r.check("save_backup 拒绝相对 IconFile", rel_raised, True)

        # 防自引用污染
        self_dll = os.path.join(td1, "icon_self.dll")
        with open(self_dll, "wb") as f:
            f.write(b"x")
        r.check("拒绝把自身目录 DLL 存为原始备份", m.save_backup(PROF_C, self_dll, 1, 0, app_dir=td1), None)

        # 导出 + 受限导入（含 UTF-8 BOM 与负数归一化）
        export_file = os.path.join(td1, "exported.json")
        r.check("全量导出 2 条备份", m.export_backups_to_file(export_file, app_dir=td1), 2)

        m.save_backup(PROF_B, SYS_DLL, 1, 9, app_dir=td2)
        imported, _skipped = m.import_backups_from_file(export_file, known_profiles=[PROF_A, PROF_B], app_dir=td2)
        r.check("受限导入仅新增缺失剖面", imported, 1)
        r.check("已有本地备份不被覆盖", m.load_backup(PROF_B, app_dir=td2)["iconindex"], 9)
        r.check("导入完整保留 4294967285", m.load_backup(PROF_A, app_dir=td2)["iconindex"], NEG_DWORD)

        # UTF-8 BOM + 有符号负 IconIndex (-11) 导入归一化为 4294967285
        bom_export = os.path.join(td1, "bom_neg.json")
        bom_payload = {
            "schema_version": 2,
            "backups": {
                PROF_C: {
                    "profile": PROF_C,
                    "iconfile": SYS_DLL,
                    "icontype": "REG_SZ",
                    "iconindex": -11,
                }
            },
        }
        with open(bom_export, "wb") as f:
            f.write(b"\xef\xbb\xbf" + json.dumps(bom_payload).encode("utf-8"))
        imp_neg, _sk = m.import_backups_from_file(bom_export, known_profiles=[PROF_C], app_dir=td2)
        r.check("导入兼容 UTF-8 BOM 且负数 -11 归一化为 4294967285",
                (imp_neg, m.load_backup(PROF_C, app_dir=td2)["iconindex"]), (1, NEG_DWORD))

        # 导入拦截未知剖面/缺失文件/非法类型/相对路径
        bad_export = os.path.join(td1, "bad_export.json")
        with open(bad_export, "w", encoding="utf-8") as f:
            json.dump({
                "schema_version": 2,
                "backups": {
                    "p1": {"profile": PROF_C, "iconfile": SYS_DLL, "icontype": "REG_SZ", "iconindex": 0},
                    "p2": {"profile": PROF_A, "iconfile": r"C:\Windows\System32\_no_such.dll", "icontype": "REG_SZ", "iconindex": 0},
                    "p3": {"profile": PROF_A, "iconfile": SYS_DLL, "icontype": "REG_DWORD", "iconindex": 0},
                    "p4": {"profile": PROF_A, "iconfile": "shell32.dll", "icontype": "REG_SZ", "iconindex": 0},
                },
            }, f)
        imp_bad, skip_bad = m.import_backups_from_file(bad_export, known_profiles=[PROF_A], app_dir=td1)
        r.check("拒绝未知剖面/缺失文件/非法类型/相对路径导入", (imp_bad, len(skip_bad) == 4), (0, True))

    # P0-2：损坏 backups.json 转存 .corrupt 并拒绝覆盖历史备份
    with tempfile.TemporaryDirectory() as td_c:
        bpath = os.path.join(td_c, "backups.json")
        corrupt_raw = b"{corrupt json content..."
        with open(bpath, "wb") as f:
            f.write(corrupt_raw)
        try:
            m.save_backup(PROF_A, SYS_DLL, 1, 0, app_dir=td_c)
            corrupt_blocked = False
        except m.BackupLoadError:
            corrupt_blocked = True
        corrupt_copy = bpath + ".corrupt"
        r.check("损坏 backups.json 抛 BackupLoadError 阻止覆盖", corrupt_blocked, True)
        r.check("损坏 backups.json 已转存 .corrupt 副本",
                os.path.exists(corrupt_copy) and open(corrupt_copy, "rb").read() == corrupt_raw, True)
        r.check("原始损坏 backups.json 未被新记录覆盖", open(bpath, "rb").read(), corrupt_raw)

    # P0-2：只读 backups.json 导致落盘失败时 save_backup 必须抛 OSError（不可吞错）
    with tempfile.TemporaryDirectory() as td_ro:
        bpath_ro = os.path.join(td_ro, "backups.json")
        m.save_backup(PROF_A, SYS_DLL, 1, 0, app_dir=td_ro)
        os.chmod(bpath_ro, stat.S_IREAD)
        try:
            try:
                m.save_backup(PROF_B, SYS_DLL, 1, 2, app_dir=td_ro)
                ro_raised = False
            except OSError:
                ro_raised = True
            r.check("save_backup 写只读 backups.json 抛 OSError", ro_raised, True)
        finally:
            os.chmod(bpath_ro, stat.S_IWRITE | stat.S_IREAD)

    r.section("C. 隔离临时 HKCU 沙箱端到端回归（负 DWORD / 半写回滚 / 过期 .done）")
    sandbox_rel = r"Software\ImeIconTool_Test_%s" % uuid.uuid4().hex
    sandbox_hkey = None
    orig_cwd = os.getcwd()
    try:
        sandbox_hkey = winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, sandbox_rel, 0, winreg.KEY_ALL_ACCESS,
        )
        # 写入两个隔离测试剖面 + 一个带引号的 COM InprocServer32
        ka = winreg.CreateKeyEx(sandbox_hkey, PROF_A, 0, winreg.KEY_ALL_ACCESS)
        try:
            winreg.SetValueEx(ka, "Description", 0, winreg.REG_SZ, "测试负资源ID输入法")
            winreg.SetValueEx(ka, "IconFile", 0, winreg.REG_SZ, SYS_DLL)
            winreg.SetValueEx(ka, "IconIndex", 0, winreg.REG_DWORD, NEG_DWORD)
        finally:
            winreg.CloseKey(ka)

        kb = winreg.CreateKeyEx(sandbox_hkey, PROF_B, 0, winreg.KEY_ALL_ACCESS)
        try:
            winreg.SetValueEx(kb, "Description", 0, winreg.REG_SZ, "测试环境变量输入法")
            winreg.SetValueEx(kb, "IconFile", 0, winreg.REG_EXPAND_SZ, r"%SystemRoot%\System32\shell32.dll")
            winreg.SetValueEx(kb, "IconIndex", 0, winreg.REG_DWORD, 0)
        finally:
            winreg.CloseKey(kb)

        kcom = winreg.CreateKeyEx(
            sandbox_hkey, r"SOFTWARE\Classes\CLSID\%s\InprocServer32" % CLSID_B, 0, winreg.KEY_ALL_ACCESS,
        )
        try:
            winreg.SetValueEx(kcom, "", 0, winreg.REG_SZ, '"%s"' % SYS_DLL)
        finally:
            winreg.CloseKey(kcom)

        # 1. 隔离枚举与带引号 COM 推导
        imes = m.enum_imes(root_key=sandbox_hkey)
        r.check("隔离 HKCU 枚举到 2 个测试剖面", len(imes), 2)
        info_a = m._read_profile(PROF_A, root_key=sandbox_hkey)
        r.check("隔离 HKCU 读出负 DWORD 4294967285", info_a["iconindex"], NEG_DWORD)
        r.check("隔离 HKCU 带引号 COM InprocServer32 推导成功",
                m.find_fallback_icon(PROF_B, root_key=sandbox_hkey), SYS_DLL)

        with tempfile.TemporaryDirectory() as td:
            # 2. 负 DWORD 4294967285 完整 备份 -> 提权写 -> 提权还原 闭环 + 过期 _elev.json.done 隔离
            m.save_backup(PROF_A, info_a["iconfile"], info_a["icontype"], info_a["iconindex"], app_dir=td)
            ico = m.render_ico("测", fp, fi, 0.86)
            dll_path = m.prepare_host_dll(PROF_A, ico, peicon.build_icon_dll(ico), app_dir=td)

            # 放置一个遗留的过期 _elev.json.done = "3"，验证新随机载荷不受干扰
            stale_done = os.path.join(td, "_elev.json.done")
            with open(stale_done, "w", encoding="utf-8") as f:
                f.write("3")

            pf_w = m._make_elev_payload_path(td)
            m._atomic_write_json(pf_w, {
                "profile": PROF_A, "value": dll_path, "type": "REG_SZ", "iconindex": 0,
            })
            rc_cli_w = m.handle_cli(
                ["ImeIconTool.exe", "--elevate-write", pf_w],
                app_dir=td, root_key=sandbox_hkey,
            )
            after_w = m._read_profile(PROF_A, root_key=sandbox_hkey)
            r.check("隔离 HKCU CLI 写入成功且不受过期 .done 干扰",
                    (rc_cli_w, open(pf_w + ".done", encoding="utf-8-sig").read().strip()), (0, "0"))
            r.check("写入后 IconFile 指向宿主 DLL 且 IconIndex==0",
                    (os.path.normcase(after_w["iconfile"]), after_w["iconindex"]),
                    (os.path.normcase(dll_path), 0))

            # CWD 相对路径拦截（不能改写隔离 HKCU）
            try:
                os.chdir(td)
                rc_cwd = m.elevated_write(
                    {"profile": PROF_A, "value": os.path.basename(dll_path), "type": "REG_SZ", "iconindex": 0},
                    app_dir=td, root_key=sandbox_hkey,
                )
                r.check("隔离 HKCU 下 CWD 相对路径被拒（rc=4）", rc_cwd, 4)
            finally:
                os.chdir(orig_cwd)

            # 还原 4294967285
            bak_a = m.load_backup(PROF_A, app_dir=td)
            pf_r = m._make_elev_payload_path(td)
            m._atomic_write_json(pf_r, {
                "profile": bak_a["profile"],
                "value": bak_a["iconfile"],
                "type": bak_a["icontype"],
                "iconindex": bak_a["iconindex"],
                "restore": True,
            })
            rc_cli_r = m.handle_cli(
                ["ImeIconTool.exe", "--elevate-restore", pf_r],
                app_dir=td, root_key=sandbox_hkey,
            )
            after_r = m._read_profile(PROF_A, root_key=sandbox_hkey)
            r.check("隔离 HKCU CLI 还原成功（rc=0）",
                    (rc_cli_r, open(pf_r + ".done", encoding="utf-8-sig").read().strip()), (0, "0"))
            r.check("还原后精确保真原 IconFile/类型/4294967285",
                    (after_r["iconfile"], after_r["icontype"], after_r["iconindex"]),
                    (SYS_DLL, winreg.REG_SZ, NEG_DWORD))

            # 3. REG_EXPAND_SZ 写 -> 还原类型保真
            info_b = m._read_profile(PROF_B, root_key=sandbox_hkey)
            m.save_backup(PROF_B, info_b["iconfile"], info_b["icontype"], info_b["iconindex"], app_dir=td)
            rc_wb = m.elevated_write(
                {"profile": PROF_B, "value": dll_path, "type": "REG_SZ", "iconindex": 0},
                app_dir=td, root_key=sandbox_hkey,
            )
            bak_b = m.load_backup(PROF_B, app_dir=td)
            rc_rb = m.elevated_restore(
                {"profile": PROF_B, "value": bak_b["iconfile"], "type": bak_b["icontype"], "iconindex": bak_b["iconindex"]},
                app_dir=td, root_key=sandbox_hkey,
            )
            after_rb = m._read_profile(PROF_B, root_key=sandbox_hkey)
            r.check("REG_EXPAND_SZ 写入并还原后保真原值与类型",
                    (rc_wb, rc_rb, after_rb["iconfile"], after_rb["icontype"]),
                    (0, 0, r"%SystemRoot%\System32\shell32.dll", winreg.REG_EXPAND_SZ))

            # 4. P1-4 半写回滚：IconFile 写入成功但 IconIndex 抛 OSError 时自动恢复原 IconFile
            def _fail_on_index(key, name, reserved, rtype, val):
                if name == "IconIndex":
                    raise OSError("simulated partial registry write failure")
                return winreg.SetValueEx(key, name, reserved, rtype, val)

            rc_half = m._write_profile_icon(
                PROF_A, dll_path, winreg.REG_SZ, 0,
                root_key=sandbox_hkey, set_value_fn=_fail_on_index,
            )
            after_half = m._read_profile(PROF_A, root_key=sandbox_hkey)
            r.check("半写失败返回 rc=7 且自动回滚 IconFile 与原类型",
                    (rc_half, after_half["iconfile"], after_half["icontype"], after_half["iconindex"]),
                    (7, SYS_DLL, winreg.REG_SZ, NEG_DWORD))
    finally:
        if sandbox_hkey is not None:
            winreg.CloseKey(sandbox_hkey)
        _delete_reg_tree(winreg.HKEY_CURRENT_USER, sandbox_rel)
        # 确认临时注册表键已彻底删除
        try:
            k_chk = winreg.OpenKey(winreg.HKEY_CURRENT_USER, sandbox_rel, 0, winreg.KEY_READ)
            winreg.CloseKey(k_chk)
            cleaned = False
        except FileNotFoundError:
            cleaned = True
        r.check("finally 彻底删除隔离 HKCU 临时测试键", cleaned, True)


if __name__ == "__main__":
    runner = Runner()
    run(runner)
    sys.exit(runner.finish())
