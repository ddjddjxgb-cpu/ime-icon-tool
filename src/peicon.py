# -*- coding: utf-8 -*-
"""
peicon.py —— 纯 Python 生成「图标宿主 DLL」，不依赖任何外部程序。

生成最小 x64 纯资源 PE32+（DLL）：
  DOS header + stub
  PE signature + COFF header + Optional header (PE32+, Magic=0x20B)
  1 个非可执行只读节：.rsrc（资源）
    RT_ICON (3)        —— 每个尺寸一个，原始图像数据（PNG 或 DIB）
    RT_GROUP_ICON (14) —— 图标组目录（GRPICONDIR），指向上面的 RT_ICON

无代码、无入口点、无导入表、无 TLS、无可执行节。
"""
import os
import struct
import sys
import tempfile

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_DLL = 0x2000
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
RT_ICON = 3
RT_GROUP_ICON = 14
SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200
IMAGE_BASE = 0x180000000

MAX_ICO_COUNT = 256
MAX_ICO_TOTAL_BYTES = 16 * 1024 * 1024
MAX_PE_SECTIONS = 16


def _align(v, a):
    return (v + a - 1) & ~(a - 1)


def parse_ico(data):
    """把 .ico 拆成 [(entry_dict, blob_bytes), ...]。

    包含完整的头校验、边界校验与切片重叠/放大护栏。
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("ICO 输入必须是字节流")
    raw = bytes(data)
    total_len = len(raw)
    if total_len < 6:
        raise ValueError("文件太小，不是有效的 ICO")
    reserved, typ, count = struct.unpack_from("<HHH", raw, 0)
    if reserved != 0:
        raise ValueError("ICO 保留字段非法（reserved=%d）" % reserved)
    if typ != 1:
        raise ValueError("不是图标文件（type=%d）" % typ)
    if count <= 0 or count > MAX_ICO_COUNT:
        raise ValueError("图标数量非法（count=%d）" % count)
    dir_end = 6 + count * 16
    if total_len < dir_end:
        raise ValueError("ICO 目录不完整")

    out = []
    intervals = []
    sum_bytes = 0
    for i in range(count):
        o = 6 + i * 16
        w, h, cc, _rsv, planes, bpp, nbytes, off = struct.unpack_from(
            "<BBBBHHII", raw, o
        )
        if nbytes <= 0:
            raise ValueError("第 %d 个图像数据长度不能为 0" % i)
        if off < dir_end:
            raise ValueError("第 %d 个图像偏移侵入 ICO 目录区（off=%d）" % (i, off))
        if off > total_len or nbytes > total_len - off:
            raise ValueError("第 %d 个图像数据越界" % i)
        sum_bytes += nbytes
        if sum_bytes > total_len or sum_bytes > MAX_ICO_TOTAL_BYTES:
            raise ValueError("ICO 图像数据存在放大或超限异常")
        intervals.append((off, off + nbytes))
        out.append((
            dict(
                w=w or 256,
                h=h or 256,
                colorcount=cc,
                planes=planes,
                bpp=bpp,
                bytes=nbytes,
            ),
            raw[off:off + nbytes],
        ))

    intervals.sort()
    for prev_end, (cur_start, _cur_end) in zip(
        (iv[1] for iv in intervals[:-1]), intervals[1:]
    ):
        if cur_start < prev_end:
            raise ValueError("ICO 图像数据区存在重叠切片")

    return out


def make_group_icon(entries, first_icon_id=1):
    """构造 GRPICONDIR（RT_GROUP_ICON 的内容）。"""
    if not entries or len(entries) > 0xFFFF:
        raise ValueError("图标组条目数量非法：%d" % len(entries))
    if (
        isinstance(first_icon_id, bool)
        or not isinstance(first_icon_id, int)
        or first_icon_id < 1
        or first_icon_id + len(entries) - 1 > 0xFFFF
    ):
        raise ValueError("RT_ICON 资源编号越界（上限 65535）")

    buf = bytearray()
    buf += struct.pack("<HHH", 0, 1, len(entries))
    for i, (meta, _blob) in enumerate(entries):
        iid = first_icon_id + i
        nbytes = meta["bytes"]
        if not (0 < nbytes <= 0xFFFFFFFF):
            raise ValueError("图标字节长度越界：%r" % (nbytes,))
        buf += struct.pack(
            "<BBBBHHIH",
            meta["w"] if meta["w"] < 256 else 0,
            meta["h"] if meta["h"] < 256 else 0,
            meta["colorcount"] & 0xFF,
            0,
            meta["planes"] & 0xFFFF,
            meta["bpp"] & 0xFFFF,
            nbytes,
            iid,
        )
    return bytes(buf)


def _build_rsrc(tree):
    """tree = {type_id: {name_id: {lang_id: blob_bytes}}}

    目录层级：
        root ─type─▶ 类型目录 ─name─▶ 名称目录 ─lang─▶ IMAGE_RESOURCE_DATA_ENTRY ─▶ blob
    """
    types = sorted(tree)

    type_off = {}
    name_off = {}
    data_off = {}

    pos = 16 + 8 * len(types)
    for t in types:
        type_off[t] = pos
        pos += 16 + 8 * len(tree[t])
    for t in types:
        for n in sorted(tree[t]):
            name_off[(t, n)] = pos
            pos += 16 + 8 * len(tree[t][n])
    for t in types:
        for n in sorted(tree[t]):
            for lg in sorted(tree[t][n]):
                data_off[(t, n, lg)] = pos
                pos += 16

    blob_off = {}
    for t in types:
        for n in sorted(tree[t]):
            for lg in sorted(tree[t][n]):
                pos = _align(pos, 4)
                blob_off[(t, n, lg)] = pos
                pos += len(tree[t][n][lg])

    buf = bytearray(pos)

    def put_dir(off, count):
        struct.pack_into("<IIHHHH", buf, off, 0, 0, 0, 0, 0, count)

    def put_entry(off, name, value):
        struct.pack_into("<II", buf, off, name, value)

    put_dir(0, len(types))
    for i, t in enumerate(types):
        put_entry(16 + i * 8, t, 0x80000000 | type_off[t])

    for t in types:
        names = sorted(tree[t])
        put_dir(type_off[t], len(names))
        for i, n in enumerate(names):
            put_entry(type_off[t] + 16 + i * 8, n, 0x80000000 | name_off[(t, n)])

    for t in types:
        for n in sorted(tree[t]):
            langs = sorted(tree[t][n])
            put_dir(name_off[(t, n)], len(langs))
            for i, lg in enumerate(langs):
                put_entry(name_off[(t, n)] + 16 + i * 8, lg, data_off[(t, n, lg)])

    for t in types:
        for n in sorted(tree[t]):
            for lg in sorted(tree[t][n]):
                blob = tree[t][n][lg]
                struct.pack_into("<IIII", buf, data_off[(t, n, lg)], 0, len(blob), 0, 0)
                buf[blob_off[(t, n, lg)]:blob_off[(t, n, lg)] + len(blob)] = blob

    return bytes(buf), pos, blob_off, data_off


def build_icon_dll(ico_bytes, group_id=1, lang_id=0):
    """把 .ico 的内容打包成一个最小 x64 纯资源 PE（DLL）。返回 bytes。"""
    entries = parse_ico(ico_bytes)
    icons = {i + 1: blob for i, (_meta, blob) in enumerate(entries)}
    group = make_group_icon(entries, first_icon_id=1)

    tree = {
        RT_ICON: {iid: {lang_id: blob} for iid, blob in icons.items()},
        RT_GROUP_ICON: {group_id: {lang_id: group}},
    }
    rsrc, rsrc_size, blob_off, data_off = _build_rsrc(tree)

    dos = bytearray(64)
    dos[0:2] = b"MZ"
    stub = bytes([
        0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09,
        0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21,
    ])
    struct.pack_into("<I", dos, 0x3C, len(dos) + len(stub))
    headers = bytes(dos) + stub + b"PE\x00\x00"

    num_sections = 1
    opt_size = 240
    coff = struct.pack(
        "<HHIIIHH",
        IMAGE_FILE_MACHINE_AMD64,
        num_sections,
        0,
        0,
        0,
        opt_size,
        0x2022,  # DLL | EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    size_of_headers = _align(len(headers) + 20 + opt_size + 40, FILE_ALIGNMENT)
    rsrc_rva = _align(size_of_headers, SECTION_ALIGNMENT)
    rsrc_raw = _align(rsrc_size, FILE_ALIGNMENT)
    size_of_image = _align(rsrc_rva + rsrc_size, SECTION_ALIGNMENT)

    rsrc = bytearray(rsrc)
    for key, off in data_off.items():
        struct.pack_into("<I", rsrc, off, rsrc_rva + blob_off[key])

    optional = bytearray()
    optional += struct.pack(
        "<HBBIIIII",
        IMAGE_NT_OPTIONAL_HDR64_MAGIC, 14, 0, 0, rsrc_raw, 0, 0, 0,
    )
    optional += struct.pack("<Q", IMAGE_BASE)
    optional += struct.pack("<II", SECTION_ALIGNMENT, FILE_ALIGNMENT)
    optional += struct.pack("<HHHHHH", 6, 0, 0, 0, 6, 0)
    optional += struct.pack("<I", 0)
    optional += struct.pack("<II", size_of_image, size_of_headers)
    optional += struct.pack("<I", 0)
    optional += struct.pack("<HH", 3, 0x0160)
    optional += struct.pack("<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000)
    optional += struct.pack("<II", 0, 16)
    dirs = [(0, 0)] * 16
    dirs[2] = (rsrc_rva, rsrc_size)
    for rva, size in dirs:
        optional += struct.pack("<II", rva, size)
    if len(optional) != opt_size:
        raise RuntimeError("PE 可选头长度异常：%d" % len(optional))

    sect = bytearray(40)
    sect[0:8] = b".rsrc\x00\x00\x00"
    struct.pack_into("<IIII", sect, 8, rsrc_size, rsrc_rva, rsrc_raw, size_of_headers)
    struct.pack_into("<II", sect, 24, 0, 0)
    struct.pack_into("<HH", sect, 32, 0, 0)
    struct.pack_into("<I", sect, 36, 0x40000040)  # INITIALIZED_DATA | READ

    out = bytearray()
    out += headers
    out += coff
    out += bytes(optional)
    out += bytes(sect)
    if len(out) < size_of_headers:
        out += b"\x00" * (size_of_headers - len(out))
    out += bytes(rsrc)
    if len(out) < size_of_headers + rsrc_raw:
        out += b"\x00" * (size_of_headers + rsrc_raw - len(out))
    return bytes(out)


def check_pe(data):
    """对宿主 DLL 字节流做静态结构与纯资源不变量校验，返回 (ok, [消息])。

    任何截断、越界或畸形输入均返回 (False, [...])，永不抛出未捕获 struct.error。
    """
    msgs = []

    class _Stop(Exception):
        pass

    def fail(m):
        msgs.append("FAIL " + m)
        raise _Stop

    if not isinstance(data, (bytes, bytearray, memoryview)):
        return False, ["FAIL 输入不是字节流"]
    raw = bytes(data)
    total_len = len(raw)

    def need(offset, length, label):
        if offset < 0 or length < 0 or offset > total_len or length > total_len - offset:
            fail(label)

    try:
        need(0, 0x40, "缺少 MZ 头")
        if raw[:2] != b"MZ":
            fail("缺少 MZ 头")
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        if e_lfanew < 0x40:
            fail("e_lfanew 偏移非法（0x%X）" % e_lfanew)
        need(e_lfanew, 4 + 20, "PE/COFF 头截断")
        if raw[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            fail("缺少 PE 签名")

        coff = e_lfanew + 4
        machine, nsec, _ts, _sym, _nsym, opt_size, chars = struct.unpack_from(
            "<HHIIIHH", raw, coff
        )
        if machine != IMAGE_FILE_MACHINE_AMD64:
            fail("machine 不是 0x8664（实际 0x%X）" % machine)
        msgs.append("OK   machine = 0x8664 (x64)")

        if not (chars & IMAGE_FILE_DLL):
            fail("未设置 IMAGE_FILE_DLL")
        msgs.append("OK   IMAGE_FILE_DLL 已设置")

        if nsec < 1 or nsec > MAX_PE_SECTIONS:
            fail("节数量非法（%d）" % nsec)
        if opt_size < 136:
            fail("可选头长度不足（%d）" % opt_size)
        opt = coff + 20
        need(opt, opt_size, "可选头截断")

        magic = struct.unpack_from("<H", raw, opt)[0]
        if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC:
            fail("可选头 Magic 不是 PE32+（0x%X）" % magic)
        size_of_code = struct.unpack_from("<I", raw, opt + 4)[0]
        if size_of_code != 0:
            fail("纯资源 DLL 的 SizeOfCode 必须为 0（实际 %d）" % size_of_code)
        entry_point = struct.unpack_from("<I", raw, opt + 16)[0]
        if entry_point != 0:
            fail("纯资源 DLL 的 AddressOfEntryPoint 必须为 0（实际 0x%X）" % entry_point)

        num_dirs = struct.unpack_from("<I", raw, opt + 108)[0]
        if num_dirs < 3 or opt_size < 112 + 3 * 8:
            fail("DataDirectory 缺少资源表项")

        # 纯资源 DLL 不应包含导入表或 TLS 回调
        for idx_dir, label in ((1, "导入表"), (9, "TLS 表")):
            if num_dirs > idx_dir and opt_size >= 112 + (idx_dir + 1) * 8:
                d_rva, d_sz = struct.unpack_from("<II", raw, opt + 112 + idx_dir * 8)
                if d_rva != 0 or d_sz != 0:
                    fail("纯资源 DLL 不允许包含%s" % label)

        rva, size = struct.unpack_from("<II", raw, opt + 112 + 2 * 8)
        if rva == 0 or size < 16:
            fail("资源目录为空或过小")
        msgs.append("OK   资源目录 rva=0x%X size=%d" % (rva, size))

        sec_table = opt + opt_size
        need(sec_table, nsec * 40, "节表截断")

        rsrc_base = None
        for i in range(nsec):
            sec = sec_table + i * 40
            s_vsize, s_rva, s_raw, s_ptr = struct.unpack_from("<IIII", raw, sec + 8)
            s_chars = struct.unpack_from("<I", raw, sec + 36)[0]
            if s_chars & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE):
                fail("检测到可执行或代码节（characteristics=0x%X）" % s_chars)
            if s_raw > 0:
                need(s_ptr, s_raw, "节原始数据越界")
            if rva >= s_rva and s_raw > 0:
                delta = rva - s_rva
                if delta <= s_raw and size <= s_raw - delta:
                    rsrc_base = s_ptr + delta

        if rsrc_base is None:
            fail("资源目录 RVA 不在合法节范围内（可能存在负偏移或越界）")
        need(rsrc_base, size, "资源目录原始数据越界")

        def read_dir(diroff):
            if diroff < 0 or diroff > size - 16:
                fail("资源目录偏移越界（0x%X）" % diroff)
            named_cnt, id_cnt = struct.unpack_from("<HH", raw, rsrc_base + diroff + 12)
            if named_cnt != 0:
                fail("纯资源 DLL 不允许命名资源条目（NumberOfNamedEntries=%d）" % named_cnt)
            entries_end = diroff + 16 + id_cnt * 8
            if entries_end > size:
                fail("资源目录条目表越界")
            out = []
            for j in range(id_cnt):
                nm, off = struct.unpack_from("<II", raw, rsrc_base + diroff + 16 + j * 8)
                out.append((nm, off))
            return out

        counts = {}
        root_entries = read_dir(0)
        for nm, off in root_entries:
            if not (off & 0x80000000):
                fail("根资源条目未指向类型子目录")
            name_entries = read_dir(off & 0x7FFFFFFF)
            counts[nm] = len(name_entries)
            for _nid, noff in name_entries:
                if not (noff & 0x80000000):
                    fail("类型子目录条目未指向名称子目录")
                lang_entries = read_dir(noff & 0x7FFFFFFF)
                if not lang_entries:
                    fail("名称子目录缺少语言数据项")
                for _lid, doff in lang_entries:
                    if doff & 0x80000000:
                        fail("语言条目包含多余子目录层级")
                    if doff < 0 or doff > size - 16:
                        fail("资源数据项偏移越界")
                    data_rva, data_sz = struct.unpack_from(
                        "<II", raw, rsrc_base + doff
                    )
                    if data_rva < rva or data_sz == 0 or (data_rva - rva) + data_sz > size:
                        fail("资源数据 RVA/长度越界")

        msgs.append("OK   资源类型数 = %d" % len(root_entries))
        ng = counts.get(RT_GROUP_ICON)
        if ng != 1:
            fail("RT_GROUP_ICON 数量应为 1，实际 %s" % ng)
        msgs.append("OK   RT_GROUP_ICON 数量 = 1")

        ni = counts.get(RT_ICON)
        if not ni:
            fail("没有 RT_ICON")
        msgs.append("OK   RT_ICON 数量 = %d" % ni)
    except _Stop:
        pass
    except (struct.error, IndexError, ValueError, TypeError) as e:
        msgs.append("FAIL PE 结构解析异常：%s" % e)

    ok = not any(m.startswith("FAIL") for m in msgs)
    return ok, msgs


if __name__ == "__main__":
    import io
    from PIL import Image

    sizes = [16, 20, 24, 32, 48]
    imgs = [Image.new("RGBA", (s, s), (15, 108, 189, 255)) for s in sizes]
    buf = io.BytesIO()
    imgs[-1].save(buf, format="ICO", sizes=[im.size for im in imgs],
                  append_images=imgs[:-1])

    dll = build_icon_dll(buf.getvalue())
    out = os.path.join(tempfile.gettempdir(), "_peicon_selftest.dll")
    with open(out, "wb") as fh:
        fh.write(dll)
    print("wrote %s (%d bytes)" % (out, len(dll)))
    ok, msgs = check_pe(dll)
    for m in msgs:
        print("   ", m)
    print("static check:", "PASS" if ok else "FAIL")
    try:
        os.remove(out)
    except OSError:
        pass
    sys.exit(0 if ok else 1)
