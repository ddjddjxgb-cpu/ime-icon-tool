# -*- coding: utf-8 -*-
"""测试公共工具：UTF-8 输出、主程序入口加载与统一断言记录器。"""
import importlib.machinery
import importlib.util
import os
import sys

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

MAIN_ENTRY = os.path.join(SRC, "ime_icon_tool.pyw")
_CACHED_MOD = None


def load_main_module():
    global _CACHED_MOD
    if _CACHED_MOD is not None:
        return _CACHED_MOD
    if not os.path.exists(MAIN_ENTRY):
        raise FileNotFoundError("找不到主程序：%s" % MAIN_ENTRY)
    loader = importlib.machinery.SourceFileLoader("iit_main", MAIN_ENTRY)
    spec = importlib.util.spec_from_loader("iit_main", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    _CACHED_MOD = mod
    return mod


class Runner:
    def __init__(self):
        self.passed = 0
        self.fails = []

    def section(self, title):
        print()
        print("=" * 78)
        print(title)
        print("=" * 78)

    def check(self, name, got, want, detail=""):
        ok = (got == want)
        print("  [%s] %-54s got=%r want=%r %s" % (
            "OK" if ok else "FAIL", name, got, want, detail,
        ))
        if ok:
            self.passed += 1
        else:
            self.fails.append(name)
        return ok

    def finish(self):
        print()
        print("=" * 78)
        if not self.fails:
            print("结果：全部通过（%d passed, 0 failed）" % self.passed)
        else:
            print("结果：%d passed, %d failed：%s" % (
                self.passed, len(self.fails), self.fails,
            ))
        print("=" * 78)
        return 1 if self.fails else 0
