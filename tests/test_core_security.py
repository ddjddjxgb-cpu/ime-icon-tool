# -*- coding: utf-8 -*-
"""核心安全控制测试：输入校验、绝对路径收敛、提权校验、OTS UAC 与 AST 静态检查。"""
import ast
import os
import re
import sys
import tempfile

from _harness import SRC, Runner, load_main_module

GOOD_PROF = r"SOFTWARE\Microsoft\CTF\TIP\{11111111-1111-1111-1111-111111111111}\LanguageProfile\0x00000804\{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
PROF_B = r"SOFTWARE\Microsoft\CTF\TIP\{22222222-2222-2222-2222-222222222222}\LanguageProfile\0x00000804\{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
SYS_DLL = r"C:\Windows\System32\shell32.dll"

FORBIDDEN_NET_ROOTS = {
    "socket", "urllib", "requests", "http", "ftplib",
    "smtplib", "imaplib", "poplib", "nntplib", "ssl",
    "webbrowser", "aiohttp", "httpx", "xmlrpc",
}


def _iter_src_files():
    out = []
    for name in sorted(os.listdir(SRC)):
        if name.endswith((".py", ".pyw")):
            out.append(os.path.join(SRC, name))
    return out


def _docstring_nodes(tree):
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                val = node.body[0].value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    ids.add(id(val))
    return ids


def run(r: Runner):
    m = load_main_module()
    import ime_elevate
    import peicon

    r.section("A. 输入校验 —— 字符（含零宽与格式符拦截）")
    bad = [
        "", "中中", "ab", "\\", "/", ":", "*", "?", '"', "<", ">", "|",
        "\n", "\t", " ", "\x01", "\x7f", "\u200b", "\u200d", "\ufeff",
        "\u00a0", "\u00ad", None,
    ]
    for b in bad:
        ok, _why = m.validate_char(b)
        r.check("拒绝 %r" % (b,), ok, False)
    for g in ["中", "A", "五", "拼", "z", "9"]:
        ok, why = m.validate_char(g)
        r.check("接受 %r" % (g,), ok, True, why)

    r.section("B. 绝对路径收敛 —— is_within 与 CWD 相对路径拦截（P0-3）")
    appdir = m.APP_DIR
    r.check("数据目录内的绝对路径文件", m.is_within(os.path.join(appdir, "iconhost.dll"), appdir), True)
    r.check("目录本身不算在其内", m.is_within(appdir, appdir), False)
    r.check("穿越 ../", m.is_within(os.path.join(appdir, "..", "evil.dll"), appdir), False)
    r.check("穿越 ../..", m.is_within(os.path.join(appdir, "..", "..", "evil.dll"), appdir), False)
    r.check("同前缀但不同目录", m.is_within(appdir + "_evil", appdir), False)
    r.check("System32", m.is_within(r"C:\Windows\System32\evil.dll", appdir), False)
    r.check("盘根", m.is_within("C:\\", appdir), False)
    r.check("盘符相对路径 \\foo.dll", m.is_within(r"\foo.dll", appdir), False)
    r.check("含空字节路径", m.is_within(os.path.join(appdir, "a.dll\x00.txt"), appdir), False)

    orig_cwd = os.getcwd()
    with tempfile.TemporaryDirectory() as td:
        rel_dll = os.path.join(td, "icon_rel.dll")
        with open(rel_dll, "wb") as f:
            f.write(b"x")
        try:
            os.chdir(td)
            r.check("CWD==app_dir 时拒绝裸相对路径", m.is_within("icon_rel.dll", td), False)
            r.check("CWD==app_dir 时拒绝 .\\ 相对路径", m.is_within(r".\icon_rel.dll", td), False)
            r.check("is_abs_path 拒绝盘符相对路径", m.is_abs_path(r"\Windows\System32\shell32.dll"), False)
        finally:
            os.chdir(orig_cwd)

    r.section("C. IconIndex 完整 32 位 DWORD 校验与写入限制（P0-1）")
    idx_cases = [
        ({}, 0, "缺省按 0"),
        ({"iconindex": 0}, 0, "0"),
        ({"iconindex": 3}, 3, "3"),
        ({"iconindex": 4096}, 4096, "4096"),
        ({"iconindex": 4097}, 4097, "放行 >4096"),
        ({"iconindex": 4294967285}, 4294967285, "放行负资源 ID 补码 (-11)"),
        ({"iconindex": 0xFFFFFFFF}, 0xFFFFFFFF, "放行 DWORD 上界 0xFFFFFFFF"),
        ({"iconindex": 0x100000000}, None, "拒绝超 32 位上界"),
        ({"iconindex": -1}, None, "默认拒绝负数"),
        ({"iconindex": "3"}, None, "拒绝字符串"),
        ({"iconindex": True}, None, "拒绝 bool"),
        ({"iconindex": 3.0}, None, "拒绝浮点"),
        ({"iconindex": None}, None, "拒绝显式 None"),
    ]
    for payload, want, label in idx_cases:
        r.check("_checked_iconindex %s" % label, m._checked_iconindex(payload), want)

    r.check("导入兼容负数 -11 -> 4294967285",
            m._checked_iconindex({"iconindex": -11}, allow_negative=True), 4294967285)
    r.check("导入兼容最小有符号 32 位 -2^31",
            m._checked_iconindex({"iconindex": -0x80000000}, allow_negative=True), 0x80000000)
    r.check("导入拒绝超有符号 32 位下界",
            m._checked_iconindex({"iconindex": -0x80000001}, allow_negative=True), None)
    r.check("写入模式仅允许 0", m._checked_iconindex({"iconindex": 0}, max_value=0), 0)
    r.check("写入模式拒绝 1", m._checked_iconindex({"iconindex": 1}, max_value=0), None)
    r.check("写入模式拒绝 4294967285", m._checked_iconindex({"iconindex": 4294967285}, max_value=0), None)

    r.section("D. 提权写入/还原载荷校验与精确错误码")
    fp, fi = m.available_fonts()[0][1], m.available_fonts()[0][2]
    with tempfile.TemporaryDirectory() as td:
        ico = m.render_ico("测", fp, fi, 0.86)
        good_dll = os.path.join(td, "icon_valid.dll")
        with open(good_dll, "wb") as f:
            f.write(peicon.build_icon_dll(ico))
        sub = os.path.join(td, "sub")
        os.makedirs(sub, exist_ok=True)
        unnorm = os.path.join(sub, "..", "icon_valid.dll")

        rc_ok, parsed_ok = m.validate_write_payload(
            {"profile": GOOD_PROF, "value": unnorm, "type": "REG_SZ", "iconindex": 0},
            app_dir=td,
        )
        r.check("写入校验返回 rc=0 且归一化路径",
                (rc_ok, parsed_ok[1] if parsed_ok else None),
                (0, os.path.realpath(good_dll)))

        write_rejects = [
            ("非法 profile -> rc=3",
             {"profile": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "value": good_dll, "type": "REG_SZ"}, 3),
            ("空 profile -> rc=3",
             {"profile": "", "value": good_dll, "type": "REG_SZ"}, 3),
            ("System32 路径 -> rc=4",
             {"profile": GOOD_PROF, "value": SYS_DLL, "type": "REG_SZ"}, 4),
            ("目录穿越 -> rc=4",
             {"profile": GOOD_PROF, "value": os.path.join(td, "..", "evil.dll"), "type": "REG_SZ"}, 4),
            ("缺失文件 -> rc=5",
             {"profile": GOOD_PROF, "value": os.path.join(td, "missing.dll"), "type": "REG_SZ"}, 5),
            ("非法类型 REG_DWORD -> rc=6",
             {"profile": GOOD_PROF, "value": good_dll, "type": "REG_DWORD"}, 6),
            ("写入非零 IconIndex=1 -> rc=8",
             {"profile": GOOD_PROF, "value": good_dll, "type": "REG_SZ", "iconindex": 1}, 8),
            ("写入负资源 ID 补码 -> rc=8",
             {"profile": GOOD_PROF, "value": good_dll, "type": "REG_SZ", "iconindex": 4294967285}, 8),
            ("写入 bool IconIndex -> rc=8",
             {"profile": GOOD_PROF, "value": good_dll, "type": "REG_SZ", "iconindex": True}, 8),
        ]
        for label, payload, want_rc in write_rejects:
            rc, _ = m.validate_write_payload(payload, app_dir=td)
            r.check(label, rc, want_rc)

        # CWD 相对路径在 validate_write_payload 中必须返回 rc=4
        try:
            os.chdir(td)
            rc_rel, _ = m.validate_write_payload(
                {"profile": GOOD_PROF, "value": "icon_valid.dll", "type": "REG_SZ", "iconindex": 0},
                app_dir=td,
            )
            r.check("CWD==app_dir 写入相对 DLL 名被拒（rc=4）", rc_rel, 4)
        finally:
            os.chdir(orig_cwd)

        # 还原双源白名单 + 完整 32 位 DWORD + 相对路径拒绝
        m.save_backup(GOOD_PROF, SYS_DLL, 1, 4294967285, app_dir=td)
        rc_r1, p_r1 = m.validate_restore_payload(
            {"profile": GOOD_PROF, "value": SYS_DLL, "type": 1, "iconindex": 4294967285},
            app_dir=td,
        )
        r.check("还原校验接受整数 type=1 与 DWORD 4294967285",
                (rc_r1, p_r1[3] if p_r1 else None), (0, 4294967285))

        rc_r_evil, _ = m.validate_restore_payload(
            {"profile": GOOD_PROF, "value": r"C:\Windows\System32\kernel32.dll", "type": "REG_SZ", "iconindex": 0},
            app_dir=td,
        )
        r.check("还原校验拒绝未授权 DLL（rc=4）", rc_r_evil, 4)

        try:
            os.chdir(r"C:\Windows\System32")
            rc_r_rel, _ = m.validate_restore_payload(
                {"profile": GOOD_PROF, "value": "shell32.dll", "type": "REG_SZ", "iconindex": 0},
                app_dir=td,
            )
            r.check("CWD==System32 还原相对路径被拒（rc=4）", rc_r_rel, 4)
        finally:
            os.chdir(orig_cwd)

        rc_r_bool, _ = m.validate_restore_payload(
            {"profile": GOOD_PROF, "value": SYS_DLL, "type": "REG_SZ", "iconindex": True}, app_dir=td,
        )
        r.check("还原校验拒绝 bool IconIndex（rc=8）", rc_r_bool, 8)
        rc_r_type, _ = m.validate_restore_payload(
            {"profile": GOOD_PROF, "value": SYS_DLL, "type": "REG_DWORD", "iconindex": 0}, app_dir=td,
        )
        r.check("还原校验拒绝 REG_DWORD（rc=6）", rc_r_type, 6)

        with tempfile.TemporaryDirectory() as td_ext:
            fake_txt = os.path.join(td_ext, "not_a_pe.txt")
            with open(fake_txt, "w", encoding="utf-8") as f:
                f.write("not a PE file")
            m.save_backup(PROF_B, fake_txt, 1, 0, app_dir=td)
            rc_nonpe, _ = m.validate_restore_payload(
                {"profile": PROF_B, "value": fake_txt, "type": "REG_SZ", "iconindex": 0}, app_dir=td,
            )
            r.check("还原校验拒绝非 PE/ICO 备份目标（rc=9）", rc_nonpe, 9)

        # normalize_reg_type / strip quotes / resolve_system_exe
        r.check("normalize_reg_type 容错 'reg_sz'", m.normalize_reg_type("reg_sz"), "REG_SZ")
        r.check("normalize_reg_type 容错 '  reg-expand-sz  '", m.normalize_reg_type("  reg-expand-sz  "), "REG_EXPAND_SZ")
        r.check("normalize_reg_type 拒绝 bool", m.normalize_reg_type(True), None)
        r.check("expand_icon_path 剥离首尾双引号",
                m.expand_icon_path('  "C:\\Windows\\System32\\shell32.dll"  '),
                r"C:\Windows\System32\shell32.dll")
        tk_exe = m.resolve_system_exe("taskkill.exe")
        cf_exe = m.resolve_system_exe("ctfmon.exe")
        r.check("resolve_system_exe 解析 System32\\taskkill.exe",
                m.is_abs_path(tk_exe) and tk_exe.lower().endswith(r"\system32\taskkill.exe"), True)
        r.check("resolve_system_exe 解析 System32\\ctfmon.exe",
                m.is_abs_path(cf_exe) and cf_exe.lower().endswith(r"\system32\ctfmon.exe"), True)

        ok_w, msg_w = m.run_elevated_write("INVALID_PROFILE", good_dll, "reg_sz", iconindex=None, app_dir=td)
        r.check("run_elevated_write iconindex=None 不抛异常", (not ok_w) and ("代码 3" in msg_w), True)
        ok_r, msg_r = m.run_elevated_restore("INVALID_PROFILE", SYS_DLL, "reg-expand-sz", iconindex=None, app_dir=td)
        r.check("run_elevated_restore iconindex=None 不抛异常", (not ok_r) and ("代码 3" in msg_r), True)
        ok_rb, msg_rb = m.run_elevated_restore(GOOD_PROF, SYS_DLL, "reg_sz", iconindex=True, app_dir=td)
        r.check("run_elevated_restore 拒绝 bool（代码 8）", (not ok_rb) and ("代码 8" in msg_rb), True)

    r.section("E. CLI 载荷收敛、异常兜底 .done、随机文件名与 OTS UAC（P1-1/P1-2/P1-3）")
    with tempfile.TemporaryDirectory() as td:
        outside = os.path.join(os.path.dirname(td), "_outside_elev_test.json")
        cli_rc = m.handle_cli(["ImeIconTool.exe", "--elevate-write", outside], app_dir=td)
        r.check("handle_cli 拒绝目录外载荷（rc=4）", cli_rc, 4)
        r.check("被拒外部路径未写 .done", os.path.exists(outside + ".done"), False)

        # 随机文件名唯一性
        p1 = m._make_elev_payload_path(td)
        p2 = m._make_elev_payload_path(td)
        r.check("每次提权生成不同随机文件名", p1 != p2 and os.path.basename(p1).startswith("_elev_"), True)

        # UAC 取消（ShellExecuteExW 返回 0）自动清理临时载荷
        with open(p1, "w", encoding="utf-8") as f:
            f.write("{}")
        orig_sh = ime_elevate._shell32

        class _FakeCancelShell:
            def ShellExecuteExW(self, _ptr):
                return 0

        ime_elevate._shell32 = lambda: _FakeCancelShell()
        try:
            ok_c, _msg_c = ime_elevate._spawn_elevated("--elevate-write", p1, "写入", app_dir=td)
            r.check("UAC 取消返回失败并清理临时载荷", (not ok_c) and (not os.path.exists(p1)), True)
        finally:
            ime_elevate._shell32 = orig_sh

        # handle_cli 顶层 try/except 确保内部异常也原子写入 .done (10)
        crash_pf = m._make_elev_payload_path(td)
        with open(crash_pf, "w", encoding="utf-8") as f:
            f.write("{}")
        orig_ew = ime_elevate.elevated_write

        def _boom(*_a, **_kw):
            raise RuntimeError("simulated internal crash")

        ime_elevate.elevated_write = _boom
        try:
            rc_boom = ime_elevate.handle_cli(["ImeIconTool.exe", "--elevate-write", crash_pf], app_dir=td)
            done_text = open(crash_pf + ".done", encoding="utf-8-sig").read().strip() if os.path.exists(crash_pf + ".done") else ""
            r.check("handle_cli 内部异常兜底返回 10 且写入 .done", (rc_boom, done_text), (10, "10"))
        finally:
            ime_elevate.elevated_write = orig_ew

        # 无头 --self-check
        r.check("handle_cli --self-check 通过（rc=0）", m.handle_cli(["ImeIconTool.exe", "--self-check"]), 0)

        # OTS UAC 真机 Win32 SID + ProfileList 只读核验 & _resolve_ots_app_dir 边界测试
        profiles = m.list_user_profiles()
        sid_now = m.get_file_owner_sid(td)
        r.check("list_user_profiles 读取成功", isinstance(profiles, dict) and len(profiles) >= 1, True)
        r.check("get_file_owner_sid 返回合法 SID", isinstance(sid_now, str) and sid_now.startswith("S-1-"), True)

        fake_profile = os.path.join(td, "AliceProfile")
        fake_app_dir = os.path.join(fake_profile, "AppData", "Local", "ImeIconTool")
        os.makedirs(fake_app_dir, exist_ok=True)
        ots_pf = m._make_elev_payload_path(fake_app_dir)
        with open(ots_pf, "w", encoding="utf-8") as f:
            f.write("{}")
        alice_sid = "S-1-5-21-1000-2000-3000-1001"
        evil_sid = "S-1-5-21-9999-9999-9999-1002"
        pmap = {os.path.normcase(os.path.realpath(fake_profile)): alice_sid}

        r.check("OTS 接受匹配 ProfileList 与所有者 SID 的载荷",
                m._resolve_ots_app_dir(ots_pf, profile_map=pmap, owner_sid_fn=lambda _p: alice_sid, is_reparse_fn=lambda _p: False),
                os.path.realpath(fake_app_dir))
        r.check("OTS 拒绝所有者 SID 不匹配的载荷",
                m._resolve_ots_app_dir(ots_pf, profile_map=pmap, owner_sid_fn=lambda _p: evil_sid, is_reparse_fn=lambda _p: False),
                None)
        r.check("OTS 拒绝重解析点/符号链接目录或文件",
                m._resolve_ots_app_dir(ots_pf, profile_map=pmap, owner_sid_fn=lambda _p: alice_sid, is_reparse_fn=lambda _p: True),
                None)
        bad_name = os.path.join(fake_app_dir, "_elev.json")
        with open(bad_name, "w", encoding="utf-8") as f:
            f.write("{}")
        r.check("OTS 拒绝非随机命名的固定 _elev.json",
                m._resolve_ots_app_dir(bad_name, profile_map=pmap, owner_sid_fn=lambda _p: alice_sid, is_reparse_fn=lambda _p: False),
                None)

    r.section("F. AST 全量静态安全检查（覆盖全部 src/*.py 与 .pyw）")
    net_imports = []
    explorer_refs = []
    privacy_leaks = []
    set_value_locs = []
    user_dir_re = re.compile(r"(?i)[a-z]:[\\/]users[\\/]")
    fixed_drive_re = re.compile(r"[A-Za-z]:[\\/](?!Windows|Program Files|ProgramData)[A-Za-z]")

    for path in _iter_src_files():
        bname = os.path.basename(path)
        src_text = open(path, encoding="utf-8").read()
        tree = ast.parse(src_text, filename=bname)
        doc_ids = _docstring_nodes(tree)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    if root_mod in FORBIDDEN_NET_ROOTS:
                        net_imports.append("%s:%s" % (bname, alias.name))
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    root_mod = node.module.split(".")[0]
                    if root_mod in FORBIDDEN_NET_ROOTS:
                        net_imports.append("%s:%s" % (bname, node.module))
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_ids:
                low = node.value.lower()
                if "explorer.exe" in low:
                    explorer_refs.append("%s:%r" % (bname, node.value))
                if user_dir_re.search(node.value) or fixed_drive_re.search(node.value):
                    privacy_leaks.append("%s:%r" % (bname, node.value))

        # 检查 SetValueEx 调用点仅存在于 _write_profile_icon 中
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        fn = sub.func
                        if isinstance(fn, ast.Attribute) and fn.attr == "SetValueEx":
                            set_value_locs.append((bname, node.name))
            else:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        fn = sub.func
                        if isinstance(fn, ast.Attribute) and fn.attr == "SetValueEx":
                            set_value_locs.append((bname, "<module>"))

    r.check("全部源码 AST 无任何网络库导入", net_imports, [])
    r.check("全部源码 AST 可执行代码无 explorer.exe 引用", explorer_refs, [])
    r.check("全部源码 AST 无硬编码用户目录或非系统盘路径", privacy_leaks, [])
    r.check("SetValueEx 仅集中于 ime_core._write_profile_icon",
            bool(set_value_locs) and all(loc == ("ime_core.py", "_write_profile_icon") for loc in set_value_locs),
            True, str(set_value_locs))


if __name__ == "__main__":
    runner = Runner()
    run(runner)
    sys.exit(runner.finish())
