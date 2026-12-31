# -*- coding: utf-8 -*-
"""界面业务动作混入类（应用、还原、刷新任务栏、导出/导入与诊断窗口）。"""
import os
import sys
import threading
import time
import tkinter as tk
import winreg
from tkinter import filedialog, messagebox

from ime_backup import (
    BackupLoadError,
    _load_all_backups,
    export_backups_to_file,
    import_backups_from_file,
    load_backup,
    save_backup,
)
from ime_core import (
    APP_DIR,
    APP_NAME,
    LOG_TXT,
    _read_profile,
    ensure_app_dir,
    enum_imes,
    expand_icon_path,
    find_fallback_icon,
    is_admin,
    is_within,
    reg_value_type_name,
    validate_char,
)
from ime_elevate import restart_ctfmon, run_elevated_restore, run_elevated_write
from ime_gui_steps import BG
from ime_icon import cleanup_unused_dlls, prepare_host_dll, render_ico


class ActionsMixin:
    def _snapshot_dlls(self):
        if not os.path.isdir(APP_DIR):
            return set()
        try:
            return {
                os.path.normcase(os.path.realpath(e.path))
                for e in os.scandir(APP_DIR)
                if e.is_file(follow_symlinks=False) and e.name.lower().endswith(".dll")
            }
        except OSError:
            return set()

    def _cleanup_orphan_dll(self, dll_path, existed_before):
        if not dll_path or os.path.normcase(os.path.realpath(dll_path)) in existed_before:
            return
        try:
            if os.path.exists(dll_path):
                os.remove(dll_path)
        except OSError:
            pass

    def do_apply(self):
        if self._busy:
            return
        if not self.sel:
            messagebox.showinfo("请先选择", "请先选择一个输入法。")
            return
        _name, prof, _cached_icon, _cached_itype, _cached_idx = self.sel
        ok, why = validate_char(self.char.get())
        if not ok:
            messagebox.showwarning("字符不合适", why)
            return

        live = _read_profile(prof)
        if not live:
            messagebox.showerror("剖面不存在", "目标输入法注册表项已不存在，请返回第 1 步重新扫描。")
            return
        icon, itype, idx = live["iconfile"], live["icontype"], live["iconindex"]

        ensure_app_dir()
        existed_before = self._snapshot_dlls()
        fp, fi = self._current_font()
        self.say("正在生成图标文件（样式：%s）…" % self.style_var.get())
        try:
            ico = render_ico(self.char.get(), fp, fi, self.ratio.get(), style=self.style_var.get())
            import peicon
            data = peicon.build_icon_dll(ico)
            dll_path = prepare_host_dll(prof, ico, data)
        except Exception as e:
            self.say("生成或校验失败：%s" % e)
            messagebox.showerror(
                "生成失败",
                "【出了什么错】生成或校验图标文件失败\n"
                "【为什么】%s\n"
                "【怎么办】未写入注册表，系统状态未改变；请更换字体/字符后重试。" % e,
            )
            return

        self.say("图标文件已生成并通过校验：%s" % os.path.basename(dll_path))
        if not is_within(dll_path, APP_DIR):
            self._cleanup_orphan_dll(dll_path, existed_before)
            messagebox.showerror("安全检查未通过", "目标路径不在程序数据目录内，已中止。")
            return
        cur_idx = 0 if idx is None else idx
        if os.path.normcase(expand_icon_path(icon)) == os.path.normcase(os.path.realpath(dll_path)) and cur_idx == 0:
            self.say("已经是这个图标，无需重复写入。")
            messagebox.showinfo("无需修改", "当前输入法已经指向完全相同的图标。")
            return

        try:
            saved = save_backup(prof, icon, itype, idx)
            if saved is None:
                fb = find_fallback_icon(prof)
                if fb:
                    save_backup(prof, fb, winreg.REG_SZ, 0)
                    self.say("原备份缺失且当前已指向工具目录，已从 COM 组件补录原始图标：%s" % fb)
                else:
                    self.say("提示：当前图标已指向工具目录且无历史备份，继续更新。")
            else:
                self.say("已确认原始备份（值类型 %s）。" % reg_value_type_name(saved.get("icontype")))
        except (BackupLoadError, OSError, ValueError) as e:
            self._cleanup_orphan_dll(dll_path, existed_before)
            self.say("备份失败，已中止写入：%s" % e)
            messagebox.showerror(
                "备份失败，已中止",
                "【出了什么错】无法安全保存原始图标备份\n"
                "【为什么】%s\n"
                "【怎么办】已中止注册表写入，系统状态未改变。请检查 %s 中的备份文件后重试。"
                % (e, APP_DIR),
            )
            return

        self._set_busy(True)
        self.say("正在后台请求写入注册表（若弹出 UAC 请点击「是」）…")

        def work():
            # 字面量宿主 DLL 路径一律以 REG_SZ 写入，避免含 % 用户名触发环境变量误展开
            ok_w, msg_w = run_elevated_write(prof, dll_path, "REG_SZ", 0)
            removed = 0
            if ok_w:
                imes_now = enum_imes()
                if imes_now:
                    active = [expand_icon_path(r[2]) for r in imes_now] + [dll_path]
                    removed = cleanup_unused_dlls(active)
            else:
                self._cleanup_orphan_dll(dll_path, existed_before)

            def finish():
                self._set_busy(False)
                self.say(msg_w.replace("\n", " "))
                if ok_w:
                    if removed:
                        self.say("已清理 %d 个不再引用的旧图标文件。" % removed)
                    self._scan_imes(preserve_prof=prof)
                    messagebox.showinfo(
                        "完成",
                        "已应用。\n\n如果任务栏图标没变，请点「刷新任务栏」，或注销后重新登录。",
                    )
                else:
                    messagebox.showerror("未完成", msg_w)
            self._post(finish)

        threading.Thread(target=work, daemon=True).start()

    def do_restore(self):
        if self._busy:
            return
        sel_name = self.sel[0] if self.sel else ""
        sel_prof = self.sel[1] if self.sel else None

        try:
            allb = _load_all_backups()
            b = allb.get(sel_prof) if sel_prof else load_backup()
        except BackupLoadError as e:
            self.say("读取备份失败：%s" % e)
            messagebox.showerror(
                "备份文件异常",
                "【出了什么错】无法读取历史备份文件\n"
                "【为什么】%s\n"
                "【怎么办】请检查数据目录里的 backups.json 与 .corrupt 副本，修复后再还原。" % e,
            )
            return

        if not b:
            if not allb:
                messagebox.showinfo("没有备份", "还没有任何备份记录，说明本程序未修改过任何设置。")
                return
            if sel_prof:
                by_prof = {r[1]: r[0] for r in self.imes}
                names = [by_prof.get(p) or p.rsplit("\\", 1)[-1] for p in allb]
                messagebox.showinfo(
                    "这个输入法没有备份",
                    "「%s」没有改动记录，本程序没有它的原始值，无法自动还原。\n\n"
                    "有备份的是：\n  %s\n\n请先选中对应的输入法，再点还原。"
                    % (sel_name or "当前项", "\n  ".join(names)),
                )
            return

        target = b.get("iconfile", "")
        missing = bool(target) and not os.path.exists(expand_icon_path(target))
        if missing:
            fallback = find_fallback_icon(b.get("profile", ""))
            if not fallback:
                messagebox.showerror(
                    "无法还原",
                    "【出了什么错】备份的原图标文件已不存在，且无法推导主模块\n"
                    "【为什么】原路径 %s 已失效，COM 注册表中也未找到可用的 InprocServer32。\n"
                    "【怎么办】请重新安装该输入法以重置其系统注册表项。" % target,
                )
                return
            if not messagebox.askyesno(
                "备份指向的文件已不存在",
                "备份记录的目标是：\n%s\n\n这个文件现在已经不存在了。\n"
                "是否改为还原成该输入法主程序自带的原始图标？\n（%s）" % (target, fallback),
            ):
                return
            b = dict(b, iconfile=fallback, icontype="REG_SZ", iconindex=0)
            self.say("备份目标缺失，改用该输入法主模块自带图标：%s" % fallback)
        else:
            if not messagebox.askyesno(
                "还原",
                "将把图标设置还原为改动前的原值：\n\n%s\n\n需要管理员权限（可能会弹 UAC）。继续吗？" % target,
            ):
                return

        vtype = b.get("icontype") or "REG_SZ"
        raw_idx = b.get("iconindex", 0)
        idx = 0 if raw_idx is None else raw_idx
        self._set_busy(True)
        self.say("正在后台还原…")

        def work():
            ok_r, msg_r = run_elevated_restore(b["profile"], b["iconfile"], vtype, idx)
            removed = 0
            if ok_r:
                imes_now = enum_imes()
                if imes_now:
                    active = [expand_icon_path(r[2]) for r in imes_now]
                    removed = cleanup_unused_dlls(active)

            def finish():
                self._set_busy(False)
                self.say(msg_r.replace("\n", " "))
                if ok_r:
                    if removed:
                        self.say("已清理 %d 个不再引用的图标文件。" % removed)
                    self._scan_imes(preserve_prof=b["profile"])
                    messagebox.showinfo("已还原", "已还原为原始图标。\n\n若未变化，请点「刷新任务栏」或注销重登。")
                else:
                    messagebox.showerror("未完成", msg_r)
            self._post(finish)

        threading.Thread(target=work, daemon=True).start()

    def do_refresh(self):
        """只重启 TSF 宿主（ctfmon.exe），绝不碰桌面壳层进程。"""
        if self._busy:
            return
        if not messagebox.askyesno(
            "刷新图标",
            "本程序会重启 Windows 输入法宿主进程（ctfmon.exe）。\n"
            "这不会关闭你的任何窗口，也不会影响桌面。\n\n"
            "如果刷新后图标仍未变化，注销后重新登录一定能生效。\n\n继续吗？",
        ):
            return

        self._set_busy(True)
        self.say("正在重启输入法宿主进程（ctfmon.exe）…")

        def work():
            ok_rf, msg_rf = restart_ctfmon()
            def finish():
                self._set_busy(False)
                self.say(msg_rf)
                if not ok_rf:
                    messagebox.showerror("刷新失败", msg_rf)
            self._post(finish)

        threading.Thread(target=work, daemon=True).start()

    def do_export(self):
        if self._busy:
            return
        try:
            allb = _load_all_backups()
        except BackupLoadError as e:
            messagebox.showerror("导出失败", "备份文件已损坏，无法导出：\n%s" % e)
            return
        if not allb:
            messagebox.showinfo("没有备份", "当前没有可导出的备份。")
            return
        p = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile="ime-icon-backups.json",
            filetypes=[("JSON", "*.json")],
        )
        if not p:
            return
        try:
            count = export_backups_to_file(p)
        except (BackupLoadError, OSError) as e:
            messagebox.showerror("导出失败", "无法保存备份文件：\n%s" % e)
            return
        self.say("已导出全部 %d 条备份到 %s" % (count, p))
        messagebox.showinfo("已导出", "已导出 %d 个输入法的原始备份：\n%s" % (count, p))

    def do_import(self):
        if self._busy:
            return
        p = filedialog.askopenfilename(title="选择之前导出的备份 JSON", filetypes=[("JSON", "*.json")])
        if not p:
            return
        known = [r[1] for r in self.imes] or [r[1] for r in enum_imes()]
        try:
            imported, skipped = import_backups_from_file(p, known)
        except (BackupLoadError, OSError, ValueError) as e:
            messagebox.showerror(
                "导入失败",
                "【出了什么错】无法读取或合并备份文件\n"
                "【为什么】%s\n"
                "【怎么办】请确认备份文件格式正确且本机 backups.json 未损坏。" % e,
            )
            return
        self.say("导入备份完成：新增 %d 条，跳过 %d 条。" % (imported, len(skipped)))
        detail = ""
        if skipped:
            detail = "\n\n跳过原因：\n• " + "\n• ".join(skipped[:8])
            if len(skipped) > 8:
                detail += "\n• …等共 %d 项" % len(skipped)
        messagebox.showinfo("导入结果", "成功导入 %d 条有效原始备份。%s" % (imported, detail))

    def show_diag(self):
        ensure_app_dir()
        try:
            backup_summary = "%d 个" % len(_load_all_backups(quarantine_corrupt=False))
        except BackupLoadError as e:
            backup_summary = "读取异常（%s）" % e
        lines = [
            "%s 诊断信息" % APP_NAME,
            "时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S"),
            "系统：%s" % (sys.getwindowsversion(),),
            "Python：%s" % sys.version.split()[0],
            "管理员：%s" % is_admin(),
            "数据目录：%s" % APP_DIR,
            "数据目录可写：%s" % os.access(APP_DIR, os.W_OK),
            "已发现输入法：%d 个" % len(self.imes),
            "已备份剖面：%s" % backup_summary,
            "本程序不联网。日志仅保存在本机数据目录。",
            "",
            "--- 操作日志 ---",
        ] + self.log_lines
        txt = "\n".join(lines)
        try:
            with open(LOG_TXT, "w", encoding="utf-8") as f:
                f.write(txt)
        except OSError:
            pass
        win = tk.Toplevel(self.root)
        win.title("诊断信息")
        win.configure(bg=BG)
        win.bind("<Escape>", lambda _e: win.destroy())
        t = tk.Text(win, width=88, height=24, font=("Consolas", 9))
        t.pack(padx=10, pady=10, fill="both", expand=True)
        t.insert("1.0", txt)
        t.configure(state="disabled")
        fr = tk.Frame(win, bg=BG)
        fr.pack(fill="x", padx=10, pady=(0, 10))
        tk.Button(
            fr, text="复制",
            command=lambda: (win.clipboard_clear(), win.clipboard_append(txt), self.say("诊断信息已复制到剪贴板。")),
            font=("Microsoft YaHei UI", 9), padx=14,
        ).pack(side="right")
        tk.Button(fr, text="关闭", command=win.destroy, font=("Microsoft YaHei UI", 9), padx=14).pack(side="right", padx=(0, 8))
