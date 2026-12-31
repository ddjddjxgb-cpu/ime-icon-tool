# -*- coding: utf-8 -*-
"""本地与 GitHub Actions 共用的打包发布脚本。

用法：
    python scripts/build_release.py
    python scripts/build_release.py --skip-tests --version v1.2.1

产物：
    dist/ImeIconTool/              --onedir 可执行目录（含 使用说明.txt）
    dist/release/ImeIconTool-win64.zip
    dist/release/SHA256SUMS.txt
    dist/release/RELEASE_NOTES.md  中文 Release 正文（供 GitHub Actions 发布使用）
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT / "dist"
BUILD_DIR = ROOT / "build"
APP_OUT = DIST_DIR / "ImeIconTool"
RELEASE_DIR = DIST_DIR / "release"
ZIP_PATH = RELEASE_DIR / "ImeIconTool-win64.zip"
SHA_PATH = RELEASE_DIR / "SHA256SUMS.txt"
RELEASE_NOTES_PATH = RELEASE_DIR / "RELEASE_NOTES.md"
CHANGELOG_PATH = ROOT / "CHANGELOG.md"
REPO_URL = "https://github.com/ddjddjxgb-cpu/ime-icon-tool"

# 剔除本程序完全不依赖的第三方重型包与标准库模块，减小 --onedir 体积。
# 注意：不可整包排除 "urllib"——Python 3.12 下 PyInstaller runtime hook
# pyi_rth_inspect -> zipfile -> zipfile._path -> pathlib 会在顶层导入 urllib.parse
# （纯字符串/URI 编码模块，不含任何网络通信能力），因此仅排除 urllib 网络子模块。
EXCLUDED_MODULES = [
    # 第三方包
    "numpy", "scipy", "matplotlib", "pandas", "psutil", "charset_normalizer",
    "requests", "urllib3", "certifi", "setuptools", "pkg_resources", "pip",
    "wheel", "pytest", "PyQt5", "PyQt6", "PySide2", "PySide6", "wx",
    "olefile", "defusedxml", "cffi", "pycparser",
    # 未使用标准库（保留 urllib / urllib.parse，仅剔除网络请求子模块）
    "unittest", "pydoc", "doctest", "xmlrpc", "pdb", "bdb", "profile",
    "cProfile", "pstats", "timeit", "trace", "turtle", "turtledemo",
    "idlelib", "lib2to3", "ensurepip", "venv", "ftplib", "smtplib",
    "imaplib", "poplib", "nntplib", "http",
    "urllib.request", "urllib.error", "urllib.response", "urllib.robotparser",
    "email", "ssl", "_ssl", "webbrowser",
]


def run(cmd, cwd=ROOT):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    env = dict(os.environ)
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    res = subprocess.run(cmd, cwd=str(cwd), env=env)
    if res.returncode != 0:
        raise SystemExit(res.returncode)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_checks():
    run([sys.executable, "tests/test_security.py"])
    run([sys.executable, "tests/smoke_test.py"])
    run([sys.executable, "scripts/check_file_size.py", "--all"])
    py_files = sorted(
        str(p.relative_to(ROOT))
        for folder in ("src", "scripts", "tests")
        for p in (ROOT / folder).glob("*")
        if p.is_file() and p.suffix in (".py", ".pyw")
    )
    run([sys.executable, "-m", "py_compile", *py_files])


_SELF_CHECK_HINTS = {
    20: "模块导入失败（标准库、tkinter、Pillow 或业务模块缺失）",
    21: "图标渲染、PE 构建或 ExtractIconExW 校验失败",
    22: "提权 CLI 安全拒绝路径未按预期拦截",
    23: "Tcl/Tk 初始化、ttk/字体或 ImageTk 预览渲染失败",
}


def verify_frozen_exe(exe_path: Path):
    """对冻结后的 ImeIconTool.exe 执行无头 CLI/GUI 初始化冒烟校验（不写 HKLM、不污染用户目录）。"""
    env = dict(os.environ)
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")

    def _run_frozen(args, timeout_sec):
        cmd = [str(exe_path), *args]
        print("+", " ".join(cmd), flush=True)
        try:
            return subprocess.run(
                cmd,
                cwd=str(exe_path.parent),
                env=env,
                capture_output=True,
                timeout=timeout_sec,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"冻结 EXE 执行超时（{timeout_sec}s）：{' '.join(args)}。"
                "在 --windowed 模式下，这通常意味着 PyInstaller runtime hook 或启动阶段抛出未捕获异常"
                "并弹出阻塞式错误框（例如缺失被 --exclude-module 误排的标准库模块）。"
            ) from exc

    res_self = _run_frozen(["--self-check"], timeout_sec=30)
    if res_self.returncode != 0:
        hint = _SELF_CHECK_HINTS.get(res_self.returncode, "")
        stderr_txt = res_self.stderr.decode("utf-8", errors="replace").strip()
        detail = "；".join(p for p in (hint, stderr_txt) if p)
        raise RuntimeError(f"冻结 EXE 无头自检失败（rc={res_self.returncode}）：{detail}")

    res_missing = _run_frozen(["--elevate-write"], timeout_sec=15)
    if res_missing.returncode != 4:
        raise RuntimeError(
            f"冻结 EXE 缺少提权载荷参数时未返回 rc=4（实际 rc={res_missing.returncode}）"
        )

    with tempfile.TemporaryDirectory() as td:
        for flag in ("--elevate-write", "--elevate-restore"):
            outside = Path(td) / f"_frozen_outside_{flag.lstrip('-').replace('-', '_')}.json"
            res_cli = _run_frozen([flag, str(outside)], timeout_sec=15)
            if res_cli.returncode != 4:
                raise RuntimeError(
                    f"冻结 EXE {flag} 未按预期拒绝外部载荷（期望 rc=4，实际 rc={res_cli.returncode}）"
                )
            if Path(str(outside) + ".done").exists():
                raise RuntimeError(f"冻结 EXE {flag} 对被拒绝的外部路径生成了 .done 文件")

    print("冻结 EXE 无头自检与提权 CLI 冒烟校验通过。", flush=True)


def write_usage_txt(target_dir: Path, version: str):
    ver_line = f"版本：{version}\n" if version else ""
    text = (
        "IME 任务栏图标工具（ImeIconTool）使用说明\n"
        "========================================\n"
        f"{ver_line}\n"
        "1. 运行方式\n"
        "   请将压缩包完整解压后再运行（_internal 文件夹必须与 ImeIconTool.exe 在同一目录）。\n"
        "   双击 ImeIconTool.exe 即可打开三步向导：\n"
        "     第 1 步：选择需要更换图标的输入法\n"
        "     第 2 步：输入 1 个字符，选择样式、字体、字重与字号并预览\n"
        "     第 3 步：点击「开始应用」，在 UAC 管理员弹窗点击「是」\n\n"
        "2. 刷新任务栏图标\n"
        "   如果任务栏输入指示器未立即刷新，可点击第 3 步里的「刷新任务栏」（仅重启 ctfmon.exe，\n"
        "   不会关闭窗口或桌面）；如仍未生效，注销后重新登录系统即可生效。\n\n"
        "3. 还原与卸载\n"
        "   - 还原：打开本程序，选中对应输入法，进入第 3 步点击「还原成原始图标」。\n"
        "   - 卸载：请先用「还原成原始图标」恢复注册表，再删除本程序文件夹以及\n"
        "     %LOCALAPPDATA%\\ImeIconTool\\ 目录，系统不会留下任何残留。\n\n"
        "4. SmartScreen 提示与校验\n"
        "   本工具未购买代码签名证书，首次运行可能出现「Windows 已保护你的电脑」提示。\n"
        "   你可核对发布页附带的 SHA256SUMS.txt（Windows 可运行：\n"
        "   certutil -hashfile ImeIconTool-win64.zip SHA256），确认一致后再点「更多信息 -> 仍要运行」。\n"
        "   本程序纯本地运行、不联网、不收集任何数据。\n"
    )
    (target_dir / "使用说明.txt").write_text(text, encoding="utf-8")


def _extract_changelog_section(version: str) -> str:
    if not version or not CHANGELOG_PATH.is_file():
        return ""
    text = CHANGELOG_PATH.read_text(encoding="utf-8")
    candidates = {version.strip(), version.strip().lstrip("v")}
    lines = text.splitlines()
    collecting = False
    buf = []
    for line in lines:
        m = re.match(r"^##\s+([^\s]+)", line.strip())
        if m:
            if collecting:
                break
            heading = m.group(1).strip()
            if heading in candidates or heading.lstrip("v") in candidates:
                collecting = True
            continue
        if collecting:
            buf.append(line)
    return "\n".join(buf).strip()


def _prev_tag(version: str) -> str:
    try:
        if version:
            res = subprocess.run(
                ["git", "describe", "--tags", "--abbrev=0", "--match", "v*", f"{version}^"],
                cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace"
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        res = subprocess.run(
            ["git", "tag", "--list", "v*", "--sort=-version:refname"],
            cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
        if res.returncode == 0:
            tags = [t.strip() for t in res.stdout.splitlines() if t.strip() and t.strip() != version]
            if tags:
                return tags[0]
    except OSError:
        pass
    return ""


def _fallback_git_changelog(prev_tag: str) -> str:
    try:
        rev_range = f"{prev_tag}..HEAD" if prev_tag else "-n 10"
        cmd = ["git", "log", rev_range, "--pretty=format:- %s"] if prev_tag else [
            "git", "log", "-n", "10", "--pretty=format:- %s"
        ]
        res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except OSError:
        pass
    return "- 常规构建更新与稳定性改进"


def write_release_notes(version: str, zip_sha: str, exe_sha: str):
    ver_label = version or "当前版本"
    prev = _prev_tag(version)
    changelog_body = _extract_changelog_section(version) or _fallback_git_changelog(prev)
    compare_line = (
        f"\n**完整提交记录**：{REPO_URL}/compare/{prev}...{version}\n"
        if (prev and version) else ""
    )

    notes = (
        f"## 更新内容（{ver_label}）\n\n"
        f"{changelog_body}\n\n"
        "---\n\n"
        "## 下载与使用\n\n"
        "1. 下载本页附件 `ImeIconTool-win64.zip` 并**完整解压**（确保 `ImeIconTool.exe` 与 `_internal` 文件夹在同一目录）。\n"
        "2. 双击运行 `ImeIconTool.exe`（无需安装 Python，包内附 `使用说明.txt`）。\n"
        "3. 按三步向导操作：选择输入法 → 输入 1 个字符并选样式、字体、字重、字号 → 点击「开始应用」并在 UAC 弹窗点「是」。\n"
        "4. 若任务栏图标未立刻变化，可点第 3 步里的「刷新任务栏」（仅重启 `ctfmon.exe`，不影响桌面或已开窗口）；如仍未生效，注销后重新登录系统即可。\n\n"
        "## 还原与卸载\n\n"
        "- **还原**：打开工具，选中对应输入法，进入第 3 步点击「还原成原始图标」，即可恢复修改前的注册表值与类型。\n"
        "- **卸载**：请**先在工具里还原成原始图标**，再删除解压目录与 `%LOCALAPPDATA%\\ImeIconTool\\`，不会留下系统残留。\n\n"
        "## 完整性校验（SHA-256）\n\n"
        "本程序**未购买代码签名证书**，首次运行可能触发 Windows SmartScreen「Windows 已保护你的电脑」提示。\n"
        "请先核对文件 SHA-256 哈希一致后再选择「更多信息 → 仍要运行」：\n\n"
        "```text\n"
        f"{zip_sha}  ImeIconTool-win64.zip\n"
        f"{exe_sha}  ImeIconTool/ImeIconTool.exe\n"
        "```\n\n"
        "Windows 校验命令：\n\n"
        "```bat\n"
        "certutil -hashfile ImeIconTool-win64.zip SHA256\n"
        "```\n\n"
        "## 适用环境与安全声明\n\n"
        "- 适用系统：**Windows 10 / 11（64 位）**\n"
        "- 纯本地运行：业务源码不含任何网络库，不联网、不收集遥测数据（打包运行时仅因 Python 标准库内部依赖保留纯字符串解析模块 `urllib.parse`，不含 `urllib.request`/`http`/`ssl` 等网络通信模块），仅修改目标输入法剖面的 `IconFile` 与 `IconIndex`\n"
        f"{compare_line}"
    )
    RELEASE_NOTES_PATH.write_text(notes, encoding="utf-8")


def build_exe(version: str):
    for p in (APP_OUT, RELEASE_DIR, BUILD_DIR / "ImeIconTool"):
        if p.exists():
            shutil.rmtree(p)
    spec_file = ROOT / "ImeIconTool.spec"
    if spec_file.exists():
        spec_file.unlink()

    pyinstaller_cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        "--name", "ImeIconTool",
        "--paths", "src",
    ]
    for mod in EXCLUDED_MODULES:
        pyinstaller_cmd.extend(["--exclude-module", mod])
    pyinstaller_cmd.append("src/ime_icon_tool.pyw")
    run(pyinstaller_cmd)

    exe_path = APP_OUT / "ImeIconTool.exe"
    internal_dir = APP_OUT / "_internal"
    if not exe_path.is_file() or not internal_dir.is_dir():
        raise RuntimeError(f"PyInstaller 产物不完整：{APP_OUT}")

    verify_frozen_exe(exe_path)
    write_usage_txt(APP_OUT, version)

    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(APP_OUT.rglob("*")):
            if file_path.is_file():
                arcname = Path("ImeIconTool") / file_path.relative_to(APP_OUT)
                zf.write(file_path, arcname.as_posix())

    with zipfile.ZipFile(ZIP_PATH, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"压缩包校验损坏：{bad}")
        names = set(zf.namelist())
        for req in ("ImeIconTool/ImeIconTool.exe", "ImeIconTool/使用说明.txt"):
            if req not in names:
                raise RuntimeError(f"压缩包缺少必要文件：{req}")

    zip_sha = sha256_file(ZIP_PATH)
    exe_sha = sha256_file(exe_path)
    lines = [
        f"{zip_sha}  {ZIP_PATH.name}",
        f"{exe_sha}  ImeIconTool/ImeIconTool.exe",
    ]
    SHA_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    write_release_notes(version, zip_sha, exe_sha)

    # 清理临时 spec，保持源码工作区干净
    if spec_file.exists():
        spec_file.unlink()

    print("\n构建完成：")
    print(f"  EXE   : {exe_path}")
    print(f"  ZIP   : {ZIP_PATH} ({ZIP_PATH.stat().st_size} bytes)")
    print(f"  SHA   : {SHA_PATH}")
    print(f"  NOTES : {RELEASE_NOTES_PATH}")


def main():
    parser = argparse.ArgumentParser(description="构建 ImeIconTool Windows 发布包")
    parser.add_argument("--skip-tests", action="store_true", help="跳过前置测试与语法检查")
    parser.add_argument("--version", default=os.environ.get("RELEASE_VERSION", ""), help="版本号标注")
    args = parser.parse_args()

    if not args.skip_tests:
        run_checks()
    build_exe(args.version.strip())


if __name__ == "__main__":
    main()
