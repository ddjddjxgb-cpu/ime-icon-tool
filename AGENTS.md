# 项目工程规则

把 Windows 任务栏输入指示器图标替换为自定义单字符的纯本地桌面工具；设计取舍见 [DESIGN.md](docs/DESIGN.md)，注册表机制与实测记录见 [REGISTRY.md](docs/REGISTRY.md)。

## 开发守则
- 提交被文件大小钩子（>20 KB / ~5,000 token）拒了，照报错按功能拆文件再提交。
- 写新函数、新规则前，先搜项目里有没有现成的。
- 开发与测试严禁修改本机真实 `HKLM\SOFTWARE\Microsoft\CTF\TIP` 注册表，也不要污染 `%LOCALAPPDATA%\ImeIconTool`。

## 防重犯清单

| 规则 | 由什么拦住 |
|---|---|
| `IconFile` 与 `IconIndex` 必须成对写入且半写失败自动回滚 | `_write_profile_icon` 单点写入回滚 + `tests/test_backup_and_registry.py` 隔离 HKCU 回归 + AST 校验 |
| 备份与还原必须完整保留无符号 32 位 `REG_DWORD`（`0..0xFFFFFFFF`），仅写入强制 `0` | `_checked_iconindex` + `tests/test_backup_and_registry.py`（`4294967285` 端到端测试） |
| 备份写盘失败或 `backups.json` 损坏时必须转存 `.corrupt` 并中止写入，严禁静默覆盖 | `BackupLoadError` + `save_backup` + `tests/test_backup_and_registry.py` |
| `is_within` 与所有写入/还原/导入路径必须强制绝对路径 | `is_abs_path` + `tests/test_core_security.py` CWD 相对路径测试 |
| `peicon.check_pe` 与 `parse_ico` 面对截断/越界/可执行节/放大样本永不抛 `struct.error` | `src/peicon.py` 边界与纯资源不变量检查 + `tests/test_peicon_security.py` 对抗测试 |
| 英文 Windows runner 下脚本中文输出不因 `cp1252` 崩溃 | 工作流 `PYTHONUTF8=1` + 脚本 `reconfigure(encoding="utf-8")` |
| 无中文字体的英文 Windows 仍可渲染图标 | `available_font_families()` 英文系统字体兜底 + `tests/test_peicon_security.py` |
| 还原校验兼容 MUI 分离资源的系统 DLL | `verify_restore_target_file` PE/ICO 头校验 + `tests/test_core_security.py` |
| 冻结 EXE 打包后必须无头 CLI 与 Tcl/Tk 冒烟通过 | `scripts/build_release.py` `verify_frozen_exe()`（`--self-check` + `--elevate-write` / `--elevate-restore`） |
| 不可整包排除 `urllib` 等被 runtime hook / 标准库顶层依赖的包 | `scripts/build_release.py` 仅排 `urllib` 网络子模块 + `tests/test_packaging.py` import-blocker 回归 |
| 单文件体积不超过 5,000 token（约 20 KB） | `.git/hooks/pre-commit` → `scripts/check_file_size.py` |
| 严禁本地路径、用户名、密钥、公网 IP、EXIF 及个人隐私入库 | `.git/hooks/pre-commit` → `publish-guard`（`--staged` + `--self-test`） |
