# 更新日志

## v1.2.3

- **修复 v1.2.2 打包版启动崩溃**：修复 `EXCLUDED_MODULES` 整包排除 `urllib` 导致 Python 3.12 打包版启动即报 `Failed to execute script 'pyi_rth_inspect' due to unhandled exception: No module named 'urllib'` 的问题；改为仅排除 `urllib` 网络请求子模块（`urllib.request` / `urllib.error` / `urllib.response` / `urllib.robotparser`），保留标准库间接依赖的纯字符串模块 `urllib.parse`
- **新增打包防回归与冻结 EXE 自检门禁**：
  - `scripts/build_release.py` 打包完成后自动执行冻结 EXE 无头自检（覆盖 Tcl/Tk 初始化、`ttk`/字体、`ImageTk` 预览渲染、ICO/PE 构建校验与 `--elevate-write` / `--elevate-restore` 外部载荷拒绝）及 `--windowed` 超时诊断
  - 新增 `tests/test_packaging.py` 在隔离子进程通过 `sys.meta_path` 拦截全部排除模块模拟冻结导入，在 CI（Python 3.12）阶段即阻断误排回归
- **安全加固与模块化整理**：
  - 备份与还原完整保留无符号 32 位 `REG_DWORD`（`0..0xFFFFFFFF`，兼容内置输入法负资源 ID 补码）；`IconFile` 与 `IconIndex` 统一成对写入且半写失败自动回滚
  - 备份损坏时自动转存 `.corrupt` 并阻断覆盖；路径收敛强制绝对路径，提权支持 Over-the-Shoulder UAC（`ProfileList` + NTFS 所有者 SID 校验）与随机载荷文件名；`peicon.py` 强化畸形/越界/可执行节对抗校验
  - 按职责将主程序与安全测试拆分为小模块，并启用单文件体积门禁与隐私脱敏检查

## v1.2.2

- **安装包大幅瘦身（约 -41%）**：通过 PyInstaller `--exclude-module` 剔除未依赖的重型第三方包与标准库模块，`ImeIconTool-win64.zip` 体积从约 32.4 MiB 降至约 19.1 MiB，下载与解压更轻快
- **补齐 Issue #1 剩余边界**：
  - `run_elevated_write` / `run_elevated_restore` 对 `iconindex=None` 自动兜底按 `0` 处理，并在拉起 UAC 前先行完成前置校验
  - `normalize_reg_type` 支持大小写与连字符容错（如 `"reg_sz"`、`"reg-expand-sz"`）
- **中文 Release 自动生成与构建精简**：自动发版流程自动生成中文标题、更新日志、使用/还原说明与内嵌 SHA-256 校验值；正式 Tag 发版不再重复上传 Actions Artifact
- **代码整理**：收拢主程序与 PE 生成模块内的重复校验与冗余代码

## v1.2.1

- **修复 Issue #1（一键还原与备份兼容）**：修复 `do_restore` / `run_elevated_restore` 向提权入口传入整数型 `icontype` 触发错误码 6 的必现 Bug，向下兼容旧版 `backup.json` 与 `1`/`2` 类型值
- **英文 Windows CI / 环境适配**：
  - GitHub Actions 与测试/构建脚本启用 UTF-8 输出兜底，避免英文系统 `cp1252` 下中文日志报错
  - 新增英文系统自带字体兜底（`Segoe UI` / `Arial` / `Tahoma`），无中文字体包时仍可正常渲染图标
- **多输入法、样式与安全增强（v1.1.1 → v1.2.1）**：
  - 新增 4 种图标样式预设（默认「白底黑字」带微圆角与细描边，浅深任务栏皆清晰；可选黑底白字、透明底黑字、透明底白字）
  - 改为按输入法剖面生成版本化宿主 DLL（`icon_<剖面哈希>_<内容哈希>.dll`），解决多输入法互相覆盖与改字文件占用锁死，并自动清理旧文件
  - `handle_cli` 要求提权载荷 JSON 收敛在数据目录内；`elevated_restore` 实施双源白名单与 PE/ICO 头校验（兼容 `tiptsf.dll` 等 MUI 分离资源系统 DLL）
  - 支持备份全量导出、受限导入与防自引用污染；新增 DPI 感知、字体/字重联动、键盘 Enter/Esc 导航及应用/还原后自动重扫注册表

## v1.1.1

- 首个面向外部用户的 `--onedir` 打包发布版本，补充使用说明与 `SHA256SUMS.txt` 校验文件
