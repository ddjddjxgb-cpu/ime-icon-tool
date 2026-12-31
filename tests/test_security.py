# -*- coding: utf-8 -*-
"""安全控制与核心行为的统一客观验收测试入口。

运行：
    python tests/test_security.py

退出码 0 = 全部通过，1 = 有失败项。
所有测试均在临时目录与隔离 HKCU 沙箱键中运行，绝不修改真实 HKLM 注册表，
绝不污染用户真实的 %LOCALAPPDATA%\\ImeIconTool 目录。
"""
import sys

from _harness import Runner
import test_backup_and_registry
import test_core_security
import test_packaging
import test_peicon_security


def main():
    runner = Runner()
    test_core_security.run(runner)
    test_peicon_security.run(runner)
    test_backup_and_registry.run(runner)
    test_packaging.run(runner)
    return runner.finish()


if __name__ == "__main__":
    sys.exit(main())
