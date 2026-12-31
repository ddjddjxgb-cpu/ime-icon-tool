# -*- coding: utf-8 -*-
"""Tkinter 三步向导各步骤视图与实时预览渲染混入类。"""
import io
import os
import struct
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

from ime_core import (
    APP_DIR,
    ICON_STYLES,
    WEIGHTS,
    expand_icon_path,
    is_admin,
    is_within,
    validate_char,
)
from ime_icon import render_ico

BG = "#f3f3f3"
CARD = "#ffffff"
FG = "#1a1a1a"
SUB = "#5a5a5a"
ACCENT = "#0f6cbd"
DANGER = "#a4262c"


class StepsMixin:
    def _step1(self):
        tk.Label(
            self.body, text="下面是这台电脑上可以改图标的输入法。选中你要改的那个。",
            bg=BG, fg=FG, font=("Microsoft YaHei UI", 10),
            wraplength=680, justify="left",
        ).pack(anchor="w")
        tk.Label(
            self.body, text="中间列显示它现在的图标来源（已替换过的项会标注「已自定义」）。",
            bg=BG, fg=SUB, font=("Microsoft YaHei UI", 9),
        ).pack(anchor="w", pady=(2, 8))

        wrap = tk.Frame(self.body, bg=BG)
        wrap.pack(fill="both", expand=True)
        try:
            line_h = tkfont.nametofont("TkDefaultFont").metrics("linespace")
            ttk.Style(self.root).configure("Treeview", rowheight=max(24, line_h + 8))
        except tk.TclError:
            pass
        cols = ("名称", "当前图标来源", "IconIndex")
        tv = ttk.Treeview(wrap, columns=cols, show="headings", height=9)
        for c, wd in zip(cols, (210, 390, 80)):
            tv.heading(c, text=c)
            tv.column(c, width=wd, anchor="w")
        for name, prof, icon, _itype, idx in self.imes:
            expanded = expand_icon_path(icon)
            bname = os.path.basename(expanded)
            cur = ("已自定义 (%s)" % bname) if is_within(expanded, APP_DIR) else bname
            tv.insert("", "end", iid=prof, values=(name, cur, idx))
        tv.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview)
        sb.pack(side="right", fill="y")
        tv.configure(yscrollcommand=sb.set)

        def on_sel(_e=None):
            sel = tv.selection()
            if sel:
                self.sel = next((r for r in self.imes if r[1] == sel[0]), None)
        tv.bind("<<TreeviewSelect>>", on_sel)
        if self.imes:
            target_iid = (
                self.sel[1]
                if (self.sel and any(r[1] == self.sel[1] for r in self.imes))
                else self.imes[0][1]
            )
            tv.selection_set(target_iid)
            tv.focus(target_iid)
            self.sel = next(r for r in self.imes if r[1] == target_iid)

    def _sync_weight_buttons(self):
        weights_map = dict(self.font_families).get(self.font_name.get(), {})
        if self.weight.get() not in weights_map:
            self.weight.set("常规" if "常规" in weights_map else next(iter(weights_map), "常规"))
        for w, btn in self._weight_buttons.items():
            btn.configure(state="normal" if (w in weights_map) else "disabled")

    def _on_font_change(self, _e=None):
        self._sync_weight_buttons()
        self._schedule_preview()

    def _schedule_preview(self, delay_ms=40):
        if self._preview_job is not None:
            try:
                self.root.after_cancel(self._preview_job)
            except tk.TclError:
                pass
        try:
            self._preview_job = self.root.after(delay_ms, self._update_preview)
        except tk.TclError:
            self._preview_job = None

    def _step2(self):
        tk.Label(
            self.body, text="输入一个汉字或字母作为图标，并选择呈现样式。",
            bg=BG, fg=FG, font=("Microsoft YaHei UI", 10, "bold"),
        ).pack(anchor="w")
        tk.Label(
            self.body,
            text="建议用单字（例如 中 / 五 / 拼）—— 两三个字在 16 像素下会糊成一团。\n"
                 "默认「白底黑字」在浅色与深色任务栏上都清楚；下方按实际像素尺寸预览。",
            bg=BG, fg=SUB, font=("Microsoft YaHei UI", 9), justify="left",
        ).pack(anchor="w", pady=(2, 10))

        row = tk.Frame(self.body, bg=BG)
        row.pack(fill="x")
        tk.Label(row, text="字符：", bg=BG, fg=FG, font=("Microsoft YaHei UI", 10)).pack(side="left")
        e = tk.Entry(row, textvariable=self.char, width=4, font=("Microsoft YaHei UI", 16), justify="center")
        e.pack(side="left", padx=(4, 16))
        e.focus_set()

        tk.Label(row, text="字体：", bg=BG, fg=FG, font=("Microsoft YaHei UI", 10)).pack(side="left")
        cb = ttk.Combobox(
            row, values=[f[0] for f in self.font_families], state="readonly",
            textvariable=self.font_name, width=13,
        )
        cb.pack(side="left", padx=(4, 16))
        cb.bind("<<ComboboxSelected>>", self._on_font_change)

        tk.Label(row, text="字重：", bg=BG, fg=FG, font=("Microsoft YaHei UI", 10)).pack(side="left")
        self._weight_buttons = {}
        for w in WEIGHTS:
            rb = tk.Radiobutton(
                row, text=w, value=w, variable=self.weight, bg=BG, fg=FG,
                selectcolor=CARD, activebackground=BG, font=("Microsoft YaHei UI", 9),
                cursor="hand2", command=self._schedule_preview,
            )
            rb.pack(side="left", padx=(2, 4))
            self._weight_buttons[w] = rb

        row_style = tk.Frame(self.body, bg=BG)
        row_style.pack(fill="x", pady=(10, 0))
        tk.Label(row_style, text="样式：", bg=BG, fg=FG, font=("Microsoft YaHei UI", 10)).pack(side="left")
        for st in ICON_STYLES:
            tk.Radiobutton(
                row_style, text=st, value=st, variable=self.style_var, bg=BG, fg=FG,
                selectcolor=CARD, activebackground=BG, font=("Microsoft YaHei UI", 9),
                cursor="hand2", command=self._schedule_preview,
            ).pack(side="left", padx=(2, 10))

        row2 = tk.Frame(self.body, bg=BG)
        row2.pack(fill="x", pady=(10, 0))
        tk.Label(row2, text="字号：", bg=BG, fg=FG, font=("Microsoft YaHei UI", 10)).pack(side="left")
        sc = ttk.Scale(
            row2, from_=0.55, to=0.95, variable=self.ratio, orient="horizontal",
            length=220, command=lambda _v: self._schedule_preview(),
        )
        sc.pack(side="left", padx=(4, 10))
        self.lbl_ratio = tk.Label(row2, text="", bg=BG, fg=SUB, font=("Consolas", 9))
        self.lbl_ratio.pack(side="left")
        tk.Checkbutton(
            row2, text="按深色任务栏预览", variable=self.dark_preview, bg=BG, fg=FG,
            selectcolor=CARD, activebackground=BG, font=("Microsoft YaHei UI", 9),
            cursor="hand2", command=self._schedule_preview,
        ).pack(side="left", padx=(20, 0))

        tk.Label(
            self.body, text="实际大小预览（16 / 20 / 24 / 32 像素，放大 3 倍观察边缘）：",
            bg=BG, fg=SUB, font=("Microsoft YaHei UI", 9),
        ).pack(anchor="w", pady=(12, 4))
        self.cv = tk.Canvas(
            self.body, height=150, bg="#e9e9e9", highlightthickness=1, highlightbackground="#d0d0d0",
        )
        self.cv.pack(fill="x")
        self._sync_weight_buttons()
        self._update_preview()

    def _current_font(self):
        weights_map = dict(self.font_families).get(self.font_name.get()) or self.font_families[0][1]
        return weights_map.get(self.weight.get()) or weights_map.get("常规") or next(iter(weights_map.values()))

    def _update_preview(self):
        self._preview_job = None
        if self.cv is None or not self.cv.winfo_exists():
            return
        if self.lbl_ratio is not None and self.lbl_ratio.winfo_exists():
            self.lbl_ratio.configure(text="%.2f" % self.ratio.get())
        ok, why = validate_char(self.char.get())
        self.cv.delete("all")
        dark = self.dark_preview.get()
        self.cv.configure(bg="#1f1f1f" if dark else "#f3f3f3")
        if not ok:
            self.cv.create_text(
                12, 44, anchor="w", fill="#ffb0b0" if dark else DANGER,
                text="⚠ " + why, font=("Microsoft YaHei UI", 10),
            )
            return
        fp, fi = self._current_font()
        try:
            d = render_ico(
                self.char.get(), fp, fi, self.ratio.get(),
                [16, 20, 24, 32], style=self.style_var.get(),
            )
        except Exception as e:
            self.cv.create_text(
                12, 44, anchor="w", fill=DANGER,
                text="预览失败：%s" % e, font=("Microsoft YaHei UI", 10),
            )
            return

        from PIL import Image, ImageTk
        _, _, cnt = struct.unpack_from("<HHH", d, 0)
        x, z = 16, 3
        self._preview_imgs = []
        for i in range(cnt):
            o = 6 + i * 16
            w_, h_, _cc, _r, _p, _b, nb, off = struct.unpack_from("<BBBBHHII", d, o)
            w_ = w_ or 256
            h_ = h_ or 256
            im = Image.open(io.BytesIO(d[off:off + nb])).convert("RGBA")
            big = im.resize((w_ * z, h_ * z), Image.NEAREST)
            tile_bg = "#2d2d2d" if dark else "#e4e4e4"
            self.cv.create_rectangle(x - 4, 14, x + w_ * z + 4, 14 + h_ * z + 4, fill=tile_bg, outline="")
            ph = ImageTk.PhotoImage(big)
            self._preview_imgs.append(ph)
            self.cv.create_image(x, 18, anchor="nw", image=ph)
            self.cv.create_text(
                x + w_ * z // 2, 18 + h_ * z + 14, text="%dpx" % w_,
                fill="#bbbbbb" if dark else "#666666", font=("Consolas", 8),
            )
            x += w_ * z + 24
            if x > 660:
                break

    def _step3(self):
        name = self.sel[0] if self.sel else "?"
        tk.Label(
            self.body, text="接下来会做这几件事：", bg=BG, fg=FG,
            font=("Microsoft YaHei UI", 10, "bold"),
        ).pack(anchor="w")
        steps = [
            "1. 在 %s 里生成该输入法专属的版本化图标 DLL 并通过校验" % APP_DIR,
            "2. 若尚未备份，把「%s」当前的原始图标设置备份到同一目录（含值类型与 IconIndex）" % name,
            "3. 修改「%s」的 IconFile 与 IconIndex —— 这一步会弹出 UAC 管理员确认" % name,
        ]
        for s in steps:
            tk.Label(
                self.body, text=s, bg=BG, fg=FG, font=("Microsoft YaHei UI", 9),
                wraplength=680, justify="left",
            ).pack(anchor="w", pady=2)
        tk.Label(
            self.body, text="每个输入法使用独立图标文件，互不覆盖；随时可点「还原成原始图标」。",
            bg=BG, fg=SUB, font=("Microsoft YaHei UI", 9),
        ).pack(anchor="w", pady=(8, 0))

        info = tk.Frame(self.body, bg=CARD, highlightbackground="#e0e0e0", highlightthickness=1, padx=10, pady=8)
        info.pack(fill="x", pady=(12, 0))
        rows = [
            ("目标输入法", name),
            ("字符与样式", "%s （%s）" % (self.char.get(), self.style_var.get())),
            ("字体与字重", "%s / %s" % (self.font_name.get(), self.weight.get())),
            ("当前管理员权限", "是（无需再弹 UAC）" if is_admin() else "否（应用时会弹 UAC）"),
        ]
        for k, v in rows:
            r = tk.Frame(info, bg=CARD)
            r.pack(fill="x")
            tk.Label(r, text=k + "：", bg=CARD, fg=SUB, width=16, anchor="w", font=("Microsoft YaHei UI", 9)).pack(side="left")
            tk.Label(r, text=str(v), bg=CARD, fg=FG, anchor="w", font=("Microsoft YaHei UI", 9)).pack(side="left")

        btns = tk.Frame(self.body, bg=BG)
        btns.pack(fill="x", pady=(12, 0))
        specs = [
            ("还原成原始图标", self.do_restore, DANGER, "#e0c0c0", 0),
            ("刷新任务栏", self.do_refresh, FG, "#d0d0d0", 8),
            ("导出备份…", self.do_export, FG, "#d0d0d0", 8),
            ("导入备份…", self.do_import, FG, "#d0d0d0", 8),
        ]
        self._step3_buttons = []
        for text, cmd, fg_c, border_c, padl in specs:
            b = tk.Button(
                btns, text=text, command=cmd, bg="#ffffff", fg=fg_c, relief="flat", bd=0,
                highlightbackground=border_c, highlightthickness=1,
                font=("Microsoft YaHei UI", 10), padx=14, pady=6, cursor="hand2",
            )
            b.pack(side="left", padx=(padl, 0))
            self._step3_buttons.append(b)
