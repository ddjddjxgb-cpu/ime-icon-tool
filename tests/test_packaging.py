# -*- coding: utf-8 -*-
"""打包排除清单与 PyInstaller runtime hook 依赖防回归测试。

验证目标：
  1. `scripts/build_release.py` 的 `EXCLUDED_MODULES` 不可整包排除 `urllib` / `urllib.parse`
     （Python 3.12 下 `pyi_rth_inspect -> zipfile -> zipfile._path -> pathlib -> urllib.parse`
     在启动阶段即会顶层导入），同时继续排除实际网络通信子模块；
  2. 在干净子进程中通过 `sys.meta_path` 拦截全部 `EXCLUDED_MODULES`，模拟冻结后运行：
     `inspect` / `zipfile` / `pathlib`、`tkinter` 全套子模块、`Pillow`（含 `Image.init()`）
     以及主程序 `--self-check` 均能无异常通过。
"""
import ast
import json
import os
import subprocess
import sys

from _harness import ROOT, SRC, Runner

BUILD_SCRIPT = os.path.join(ROOT, "scripts", "build_release.py")

REQUIRED_NET_EXCLUDES = {
    "urllib.request",
    "urllib.error",
    "urllib.response",
    "urllib.robotparser",
    "http",
    "ssl",
    "_ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "webbrowser",
}

FORBIDDEN_TOP_EXCLUDES = {
    "urllib",
    "urllib.parse",
    "pathlib",
    "zipfile",
    "inspect",
    "ipaddress",
}


def _load_excluded_modules():
    src = open(BUILD_SCRIPT, encoding="utf-8").read()
    tree = ast.parse(src, filename=BUILD_SCRIPT)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "EXCLUDED_MODULES":
                    return ast.literal_eval(node.value)
    raise RuntimeError("未在 scripts/build_release.py 中找到 EXCLUDED_MODULES")


_BLOCKER_SCRIPT = r"""
import json
import os
import sys

excluded = json.loads(sys.argv[1])
src_dir = sys.argv[2]


class _ExcludeBlocker:
    def __init__(self, names):
        self.names = tuple(names)

    def find_spec(self, fullname, path=None, target=None):
        for ex in self.names:
            if fullname == ex or fullname.startswith(ex + "."):
                raise ModuleNotFoundError(
                    f"Blocked by EXCLUDED_MODULES ({ex}): {fullname}",
                    name=fullname,
                )
        return None


# 必须在导入任何非基础模块前安装拦截器，并清除可能已缓存的被排除模块
for _m in list(sys.modules):
    if any(_m == ex or _m.startswith(ex + ".") for ex in excluded):
        del sys.modules[_m]

sys.meta_path.insert(0, _ExcludeBlocker(excluded))

# 1. 模拟 PyInstaller pyi_rth_inspect runtime hook 的启动期导入链
import inspect  # noqa: E401, E402
import zipfile  # noqa: E401, E402
import pathlib  # noqa: E401, E402

# 2. 验证 tkinter 全套界面与对话框模块
import tkinter  # noqa: E401, E402
from tkinter import filedialog, font as tkfont, messagebox, ttk  # noqa: E401, E402

# 3. 验证 Pillow 核心与插件初始化
from PIL import Image, ImageDraw, ImageFont, ImageTk  # noqa: E401, E402
Image.init()

# 4. 加载主程序并运行无头自检（含 Tcl/Tk 初始化、ICO/PE 构建与 CLI 拒绝路径）
import importlib.machinery  # noqa: E402
import importlib.util  # noqa: E402

sys.path.insert(0, src_dir)
entry = os.path.join(src_dir, "ime_icon_tool.pyw")
loader = importlib.machinery.SourceFileLoader("iit_pkg_test", entry)
spec = importlib.util.spec_from_loader("iit_pkg_test", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
rc = mod.handle_cli(["ImeIconTool.exe", "--self-check"])
if rc != 0:
    sys.stderr.write(f"--self-check returned rc={rc}\n")
    sys.exit(rc)
"""


def run(r: Runner):
    r.section("G. 打包排除清单审计与 sys.meta_path 冻结导入防回归")
    excluded = _load_excluded_modules()
    r.check("EXCLUDED_MODULES 为非空字符串列表",
            isinstance(excluded, list) and bool(excluded) and all(isinstance(x, str) for x in excluded),
            True)
    r.check("EXCLUDED_MODULES 无重复项", len(excluded) == len(set(excluded)), True)

    excl_set = set(excluded)
    bad_hits = sorted(excl_set & FORBIDDEN_TOP_EXCLUDES)
    r.check("未误排启动链必需标准库（urllib / urllib.parse / pathlib / zipfile / inspect）",
            bad_hits, [])

    missing_net = sorted(REQUIRED_NET_EXCLUDES - excl_set)
    r.check("网络通信子模块均保持在 EXCLUDED_MODULES 中", missing_net, [])

    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    res = subprocess.run(
        [sys.executable, "-I", "-c", _BLOCKER_SCRIPT, json.dumps(excluded), SRC],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    detail = (res.stderr or res.stdout or "").strip()
    r.check("拦截全部 EXCLUDED_MODULES 后 runtime hook + Tk + Pillow + --self-check 均通过",
            res.returncode, 0, detail)


if __name__ == "__main__":
    runner = Runner()
    run(runner)
    sys.exit(runner.finish())
