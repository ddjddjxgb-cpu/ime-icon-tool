# -*- coding: utf-8 -*-
"""原始图标配置备份、损坏隔离、全量导出与受限导入模块。"""
import json
import os
import time

from ime_core import (
    APP_DIR,
    _atomic_write_bytes,
    _atomic_write_json,
    _checked_iconindex,
    _is_valid_tip_profile,
    _read_json_file,
    ensure_app_dir,
    expand_icon_path,
    is_abs_path,
    is_within,
    normalize_reg_type,
    strip_path_quotes,
)
from ime_icon import verify_restore_target_file


class BackupLoadError(RuntimeError):
    """备份文件读取或解析失败（拒绝静默清空或覆盖历史备份）。"""

    def __init__(self, message, *, path=None, corrupt_copy=None):
        super().__init__(message)
        self.path = path
        self.corrupt_copy = corrupt_copy


def _backup_paths(app_dir=None):
    base = app_dir or APP_DIR
    return (
        base,
        os.path.join(base, "backup.json"),
        os.path.join(base, "backups.json"),
        os.path.join(base, "backup_history.jsonl"),
    )


def _quarantine_corrupt_copy(src_path):
    """把损坏的备份文件转存一份 .corrupt 副本，不覆盖原文件以持续阻断误写。"""
    corrupt_path = src_path + ".corrupt"
    try:
        with open(src_path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    target = corrupt_path
    if os.path.exists(corrupt_path):
        try:
            with open(corrupt_path, "rb") as f:
                if f.read() == raw:
                    return corrupt_path
        except OSError:
            pass
        target = "%s.%s.corrupt" % (src_path, time.strftime("%Y%m%d_%H%M%S"))
    try:
        _atomic_write_bytes(target, raw)
        return target
    except OSError:
        return None


def _normalize_iconfile_for_storage(iconfile, norm_type):
    """校验 iconfile 为绝对路径（或展开后为绝对路径的 REG_EXPAND_SZ）并返回归一化路径。"""
    if not isinstance(iconfile, str) or not iconfile.strip() or "\x00" in iconfile:
        return None
    cleaned = strip_path_quotes(iconfile)
    expanded = expand_icon_path(cleaned)
    if not is_abs_path(expanded):
        return None
    if norm_type == "REG_EXPAND_SZ" and "%" in cleaned:
        norm_raw = os.path.normpath(cleaned)
        if ".." in norm_raw.split("\\"):
            return None
        return norm_raw
    if not is_abs_path(cleaned):
        return None
    return os.path.normpath(cleaned)


def _normalize_backup_record(rec, *, allow_negative=False):
    if not isinstance(rec, dict) or not rec.get("profile"):
        return None
    if not _is_valid_tip_profile(rec.get("profile")):
        return None
    norm_type = normalize_reg_type(rec.get("icontype"))
    if norm_type is None:
        return None
    raw_idx = rec.get("iconindex", 0)
    idx = _checked_iconindex(
        {"iconindex": 0 if raw_idx is None else raw_idx},
        allow_negative=allow_negative,
    )
    if idx is None:
        return None
    norm_icon = _normalize_iconfile_for_storage(rec.get("iconfile"), norm_type)
    if norm_icon is None:
        return None
    return {
        "profile": rec["profile"],
        "iconfile": norm_icon,
        "icontype": norm_type,
        "iconindex": idx,
        "saved_at": rec.get("saved_at") or "",
    }


def _load_single_backup_file(path, *, is_map, quarantine_corrupt):
    if not os.path.exists(path):
        return {}
    try:
        raw = _read_json_file(path)
    except FileNotFoundError:
        return {}
    except OSError as e:
        raise BackupLoadError(
            "无法读取备份文件 %s：%s" % (os.path.basename(path), e),
            path=path,
        ) from e
    except ValueError as e:
        corrupt = _quarantine_corrupt_copy(path) if quarantine_corrupt else None
        extra = "（已转存副本：%s）" % os.path.basename(corrupt) if corrupt else ""
        raise BackupLoadError(
            "备份文件 %s JSON 已损坏%s，已拒绝覆盖历史备份：%s"
            % (os.path.basename(path), extra, e),
            path=path,
            corrupt_copy=corrupt,
        ) from e

    if not isinstance(raw, dict):
        corrupt = _quarantine_corrupt_copy(path) if quarantine_corrupt else None
        extra = "（已转存副本：%s）" % os.path.basename(corrupt) if corrupt else ""
        raise BackupLoadError(
            "备份文件 %s 顶层结构不是 JSON 对象%s，已拒绝覆盖历史备份"
            % (os.path.basename(path), extra),
            path=path,
            corrupt_copy=corrupt,
        )

    out = {}
    items = list(raw.values()) if is_map else [raw]
    for entry in items:
        norm = _normalize_backup_record(entry)
        if norm is None:
            corrupt = _quarantine_corrupt_copy(path) if quarantine_corrupt else None
            extra = "（已转存副本：%s）" % os.path.basename(corrupt) if corrupt else ""
            raise BackupLoadError(
                "备份文件 %s 包含损坏或非法记录%s，已拒绝覆盖历史备份"
                % (os.path.basename(path), extra),
                path=path,
                corrupt_copy=corrupt,
            )
        out[norm["profile"]] = norm
    return out


def _load_all_backups(app_dir=None, *, quarantine_corrupt=True):
    """返回 {profile: record}；区分文件不存在与读取/解析失败。"""
    _base, old_path, new_path, _hist = _backup_paths(app_dir)
    out = {}
    out.update(_load_single_backup_file(
        old_path, is_map=False, quarantine_corrupt=quarantine_corrupt,
    ))
    out.update(_load_single_backup_file(
        new_path, is_map=True, quarantine_corrupt=quarantine_corrupt,
    ))
    return out


def save_backup(profile_path, iconfile, icontype, iconindex, app_dir=None):
    """记录「本工具动手之前」的原始值。

    - 禁止把越界 IconIndex 静默改写为 0；非法参数抛出 ValueError。
    - 写盘失败抛出 OSError，绝不静默吞错。
    - 若已有 backups.json 损坏，_load_all_backups 抛出 BackupLoadError 阻断覆盖。
    - 同剖面绝不覆盖首次备份；绝不把数据目录内的自生成 DLL 存为原始备份。
    """
    base, _old, new_path, hist_path = _backup_paths(app_dir)
    ensure_app_dir(base)

    if not _is_valid_tip_profile(profile_path):
        raise ValueError("无效的输入法剖面路径：%r" % (profile_path,))
    norm_type = normalize_reg_type(icontype)
    if norm_type is None:
        raise ValueError("不支持的注册表值类型：%r" % (icontype,))

    raw_idx = 0 if iconindex is None else iconindex
    idx = _checked_iconindex({"iconindex": raw_idx})
    if idx is None:
        raise ValueError("IconIndex 越界或类型非法（必须是 0..4294967295 整数）：%r" % (iconindex,))

    norm_icon = _normalize_iconfile_for_storage(iconfile, norm_type)
    if norm_icon is None:
        raise ValueError("IconFile 必须是合法的绝对路径：%r" % (iconfile,))

    allb = _load_all_backups(base)
    data = dict(
        profile=profile_path,
        iconfile=norm_icon,
        icontype=norm_type,
        iconindex=idx,
        saved_at=time.strftime("%Y-%m-%d %H:%M:%S"),
    )

    if profile_path in allb:
        first = allb[profile_path]
        if first.get("iconfile") != norm_icon or first.get("iconindex", 0) != idx:
            try:
                with open(hist_path, "a", encoding="utf-8") as h:
                    h.write(json.dumps(data, ensure_ascii=False) + "\n")
            except OSError:
                pass
        return first

    if is_within(expand_icon_path(norm_icon), base):
        return None

    allb[profile_path] = data
    _atomic_write_json(new_path, allb)
    return data


def load_backup(profile_path=None, app_dir=None):
    """取备份。给了 profile 就取该剖面；没给取最近一条。"""
    allb = _load_all_backups(app_dir)
    if not allb:
        return None
    if profile_path:
        return allb.get(profile_path)
    return max(allb.values(), key=lambda r: r.get("saved_at", ""))


def export_backups_to_file(path, app_dir=None):
    """全量导出所有剖面备份到 JSON 文件，返回导出条数。"""
    allb = _load_all_backups(app_dir)
    if not allb:
        return 0
    payload = {
        "schema_version": 2,
        "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "backups": allb,
    }
    _atomic_write_json(path, payload)
    return len(allb)


def import_backups_from_file(path, known_profiles, app_dir=None):
    """受限导入备份文件：只接收本机已存在剖面、绝对路径且文件有效的记录。

    导入时兼容将有符号 32 位负 IconIndex 归一化为 idx & 0xFFFFFFFF。
    返回 (imported_count, skipped_reasons)。
    """
    base, _old, new_path, _hist = _backup_paths(app_dir)
    ensure_app_dir(base)
    raw = _read_json_file(path)

    if isinstance(raw, dict) and isinstance(raw.get("backups"), dict):
        records = list(raw["backups"].values())
    elif isinstance(raw, dict) and "profile" in raw and "iconfile" in raw:
        records = [raw]
    elif isinstance(raw, dict):
        records = list(raw.values())
    else:
        raise ValueError("备份文件格式不是有效的 JSON 对象")

    known = set(known_profiles or ())
    existing = _load_all_backups(base)
    imported = 0
    skipped = []

    for rec in records:
        if not isinstance(rec, dict):
            skipped.append("存在非对象记录，已跳过")
            continue
        prof = rec.get("profile")
        if not _is_valid_tip_profile(prof):
            skipped.append("无效剖面路径：%r" % (prof,))
            continue
        short_prof = prof.rsplit("\\", 1)[-1]
        if prof not in known:
            skipped.append("跳过本机未安装的输入法剖面：%s" % short_prof)
            continue
        if prof in existing:
            skipped.append("保留本机已有原始备份，未覆盖：%s" % short_prof)
            continue

        norm_type = normalize_reg_type(rec.get("icontype"))
        if norm_type is None:
            skipped.append("类型无效（%r）：%s" % (rec.get("icontype"), short_prof))
            continue
        idx = _checked_iconindex(rec, allow_negative=True)
        if idx is None:
            skipped.append("IconIndex 无效：%s" % short_prof)
            continue

        raw_icon = rec.get("iconfile")
        norm_icon = _normalize_iconfile_for_storage(raw_icon, norm_type)
        if norm_icon is None:
            skipped.append("图标路径非有效绝对路径：%r" % (raw_icon,))
            continue
        expanded = os.path.normpath(expand_icon_path(norm_icon))
        if not is_abs_path(expanded):
            skipped.append("展开后的图标路径不是绝对路径：%s" % norm_icon)
            continue
        if is_within(expanded, base):
            skipped.append("拒绝把工具自身目录文件作为原始备份：%s" % norm_icon)
            continue
        if not os.path.exists(expanded):
            skipped.append("目标图标文件在本机不存在：%s" % norm_icon)
            continue
        ok_pe, why_pe = verify_restore_target_file(expanded)
        if not ok_pe:
            skipped.append("目标文件结构校验失败（%s）：%s" % (why_pe, norm_icon))
            continue

        existing[prof] = {
            "profile": prof,
            "iconfile": norm_icon,
            "icontype": norm_type,
            "iconindex": idx,
            "saved_at": rec.get("saved_at") or time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        imported += 1

    if imported:
        _atomic_write_json(new_path, existing)
    return imported, skipped
