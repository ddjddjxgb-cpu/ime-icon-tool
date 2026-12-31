# -*- coding: utf-8 -*-
"""Tkinter 三步向导主窗口外壳、状态管理与导航控制。"""
import threading
import tkinter as tk
from tkinter import messagebox

from ime_core import APP_NAME, DEFAULT_STYLE, enum_imes, validate_char
from ime_gui_actions import ActionsMixin
from ime_gui_steps import ACCENT, BG, FG, SUB, StepsMixin
from ime_icon import available_font_families


class App(StepsMixin, ActionsMixin):
    def __init__(self, root):
        self.root = root
        root.title(APP_NAME)
        root.configure(bg=BG)
        self.step = 0
        self.imes = []
        self.sel = None
        self.font_families = available_font_families()
        self.char = tk.StringVar(value="中")
        self.style_var = tk.StringVar(value=DEFAULT_STYLE)
        self.font_name = tk.StringVar(value=self.font_families[0][0])
        self.weight = tk.StringVar(value="常规")
        self.ratio = tk.DoubleVar(value=0.86)
        self.dark_preview = tk.BooleanVar(value=False)
        self.log_lines = []
        self._weight_buttons = {}
        self._step3_buttons = []
        self._busy = False
        self._preview_job = None
        self._preview_imgs = []
        self.cv = None
        self.lbl_ratio = None

        # 单次绑定变量监听，避免重复进入第 2 步造成 trace 回调泄漏
        self.char.trace_add("write", self._on_char_change)

        self._build()
        self._bind_keys()
        self._scan_imes()

    def _on_char_change(self, *_args):
        if self.step == 1 and self.cv is not None:
            self._schedule_preview()

    def _bind_keys(self):
        def on_return(event):
            if self._busy:
                return
            w = event.widget
            if isinstance(w, (tk.Button, tk.Text)):
                return
            self.go_next()
        self.root.bind("<Return>", on_return)

    def _set_busy(self, busy):
        self._busy = busy
        nav_state = "disabled" if busy else "normal"
        try:
            self.b_next.configure(state=nav_state)
            self.b_back.configure(state="normal" if (not busy and self.step > 0) else "disabled")
            for btn in self._step3_buttons:
                if btn.winfo_exists():
                    btn.configure(state=nav_state)
        except tk.TclError:
            pass

    def _build(self):
        outer = tk.Frame(self.root, bg=BG, padx=16, pady=12)
        outer.pack(fill="both", expand=True)

        self.head = tk.Frame(outer, bg=BG)
        self.head.pack(fill="x")
        self.lbl_steps = tk.Label(self.head, bg=BG, fg=SUB, font=("Microsoft YaHei UI", 10))
        self.lbl_steps.pack(anchor="w")

        self.body = tk.Frame(outer, bg=BG)
        self.body.pack(fill="both", expand=True, pady=(10, 0))

        nav = tk.Frame(outer, bg=BG)
        nav.pack(fill="x", pady=(12, 0))
        self.b_back = tk.Button(
            nav, text="上一步", command=self.go_back,
            bg="#ffffff", fg=FG, relief="flat", bd=0,
            highlightbackground="#d0d0d0", highlightthickness=1,
            font=("Microsoft YaHei UI", 10), padx=16, pady=6, cursor="hand2",
        )
        self.b_back.pack(side="left")
        self.b_next = tk.Button(
            nav, text="下一步", command=self.go_next,
            bg=ACCENT, fg="white", activebackground="#0b5798",
            activeforeground="white", relief="flat", bd=0,
            font=("Microsoft YaHei UI", 10, "bold"),
            padx=18, pady=6, cursor="hand2",
        )
        self.b_next.pack(side="right")
        self.b_diag = tk.Button(
            nav, text="诊断信息", command=self.show_diag,
            bg=BG, fg=SUB, relief="flat", bd=0,
            font=("Microsoft YaHei UI", 9), cursor="hand2",
        )
        self.b_diag.pack(side="right", padx=(0, 12))

        self.log = tk.Text(
            outer, height=4, bg="#fbfbfb", fg=FG, font=("Consolas", 9),
            relief="flat", bd=0, highlightbackground="#e0e0e0",
            highlightthickness=1, wrap="word", state="disabled",
        )
        self.log.pack(fill="x", pady=(10, 0))

        self.root.update_idletasks()
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        w = min(max(740, self.root.winfo_reqwidth() + 40), sw - 60)
        h = min(max(580, self.root.winfo_reqheight() + 60), sh - 90)
        self.root.geometry("%dx%d+%d+%d" % (w, h, (sw - w) // 2, max(0, (sh - h) // 3)))
        self.root.minsize(min(660, w), min(520, h))

    def say(self, msg):
        self.log_lines.append(msg)
        try:
            self.log.configure(state="normal")
            self.log.insert("end", "• " + msg + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")
        except tk.TclError:
            pass

    def clear_body(self):
        if self._preview_job is not None:
            try:
                self.root.after_cancel(self._preview_job)
            except tk.TclError:
                pass
            self._preview_job = None
        self.cv = None
        self.lbl_ratio = None
        self._step3_buttons = []
        for c in self.body.winfo_children():
            c.destroy()

    def _fit(self):
        try:
            self.root.update_idletasks()
            sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
            w = min(max(740, self.root.winfo_reqwidth() + 40), sw - 60)
            h = min(max(580, self.root.winfo_reqheight() + 40), sh - 90)
            self.root.geometry("%dx%d" % (w, h))
        except tk.TclError:
            pass

    def render(self):
        self.clear_body()
        self.lbl_steps.configure(text="第 %d / 3 步　%s" % (
            self.step + 1, ["选择输入法", "设计图标", "应用更改"][self.step]))
        if self.step == 0:
            self._step1()
        elif self.step == 1:
            self._step2()
        else:
            self._step3()
        self.b_next.configure(text="下一步" if self.step < 2 else "开始应用")
        self._set_busy(self._busy)
        self._fit()

    def go_back(self):
        if self._busy:
            return
        if self.step > 0:
            self.step -= 1
            self.render()

    def go_next(self):
        if self._busy:
            return
        if self.step == 0:
            if not self.sel:
                messagebox.showinfo("请先选择", "请先在列表里选中一个输入法。")
                return
            self.step = 1
        elif self.step == 1:
            ok, why = validate_char(self.char.get())
            if not ok:
                messagebox.showwarning("字符不合适", why)
                return
            self.step = 2
        else:
            self.do_apply()
            return
        self.render()

    def _post(self, fn):
        try:
            self.root.after(0, fn)
        except (RuntimeError, tk.TclError):
            pass

    def _scan_imes(self, preserve_prof=None):
        def work():
            imes = enum_imes()
            def apply_result():
                self.imes = imes
                if preserve_prof:
                    matched = next((r for r in imes if r[1] == preserve_prof), None)
                    self.sel = matched or (imes[0] if imes else None)
                elif self.sel:
                    matched = next((r for r in imes if r[1] == self.sel[1]), None)
                    self.sel = matched or (imes[0] if imes else None)
                self._after_scan()
            self._post(apply_result)
        threading.Thread(target=work, daemon=True).start()
        self.say("正在读取本机的输入法列表…")

    def _after_scan(self):
        self.say("找到 %d 个可改图标的输入法。" % len(self.imes))
        self.render()
