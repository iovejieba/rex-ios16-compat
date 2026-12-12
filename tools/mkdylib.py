#!/usr/bin/env python3
"""
mkdylib.py — 纯 Python 生成 arm64 iOS dylib（Mach-O），无编译器 / 无 iOS SDK。

为 Rex 1.3 生成 iOS16 兼容层扩展库 libiOS16CompatExt.dylib：
导出 1.3 新增、iOS16 上缺失的全部 Swift 符号。

设计要点
  - 桩函数只做 `mov x0,#0 ; ret`，不引用任何外部符号
    → 链接期无需 libSystem，也就不需要 iOS SDK
  - metadata accessor (…VMa) 生成 adrp+add+ret，返回对应描述符地址
  - 数据符号按 64 字节对齐排布，首字写入合法 kind，避免 runtime 读到野指针

用法
  python mkdylib.py --symbols build/symbols.json --out build/libiOS16CompatExt.dylib --verify
"""
import struct
import sys
import os
import json
import argparse
import hashlib

# 确保在 Windows GBK 控制台下不因中文输出崩溃
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

CPU_ARM64 = 0x0100000C
MH_DYLIB = 0x6
MH_MAGIC_64 = 0xFEEDFACF
FLAGS = 0x00100085          # NOUNDEFS | DYLDLINK | TWOLEVEL | APP_EXTENSION_SAFE

LC_ID_DYLIB = 0xD
LC_LOAD_DYLIB = 0xC
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_BUILD_VERSION = 0x32
LC_DYLD_INFO_ONLY = 0x80000022
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_DYLD_EXPORTS_TRIE = 0x80000033

N_SECT = 0x0E
N_EXT = 0x01
PLATFORM_IOS = 2

VM_PROT_READ = 1
VM_PROT_WRITE = 2
VM_PROT_EXECUTE = 4

# Swift 类型元数据 kind（低 16 位 flags 的 bit0-4）
KIND_STRUCT = 0x200
KIND_ENUM = 0x201
KIND_CLASS = 0x000
KIND_OPTIONAL = 0x203


def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def cstr(s):
    return s.encode() + b"\x00"


def align_up(n, a):
    return (n + a - 1) // a * a


# ─────────────────────────────── 导出 trie ───────────────────────────────

def make_exports_trie(entries):
    import trie as _trie
    return _trie.encode(entries)


# ─────────────────────────────── 指令编码 ───────────────────────────────

def enc_adrp_add(rd, pc, target):
    """adrp x{rd}, page(target) ; add x{rd}, x{rd}, #off"""
    delta = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    immlo = delta & 0x3
    immhi = (delta >> 2) & 0x7FFFF
    adrp = 0x90000000 | (immlo << 29) | (immhi << 5) | rd
    add = 0x91000000 | ((target & 0xFFF) << 10) | (rd << 5) | rd
    return struct.pack("<II", adrp, add)


MOV_X0_0 = struct.pack("<I", 0xD2800000)
RET = struct.pack("<I", 0xD65F03C0)


# ─────────────────────────────── 主构建 ───────────────────────────────

def build(symbols, install_name, out_path, platform_min=(16, 0, 0), sdk=(16, 0, 0)):
    funcs = [s for s in symbols if s["kind"] == "function"]
    datas = [s for s in symbols if s["kind"] == "data"]

    TEXT_SLOT = 16          # 每个函数固定 4 条指令
    DATA_SLOT = 64          # 每个数据符号 64 字节

    idlib = cstr(install_name)
    lc_id_size = align_up(24 + len(idlib), 8)

    lc_total = (
        32
        + lc_id_size
        + 24                                  # BUILD_VERSION (ntools=0)
        + (72 + 80)                           # __TEXT  + __text
        + (72 + 80)                           # __DATA_CONST + __const
        + 72                                  # __LINKEDIT
        + 48                                  # DYLD_INFO_ONLY (12 x u32)
        + 24                                  # SYMTAB
        + 80                                  # DYSYMTAB
        + 16                                  # EXPORTS_TRIE
        + 24                                  # UUID
    )
    text_off = align_up(lc_total, 16)
    text_size = max(len(funcs) * TEXT_SLOT, 16)
    text_end = text_off + text_size

    data_off = align_up(text_end, 0x4000)
    data_size = max(len(datas) * DATA_SLOT, DATA_SLOT)
    data_end = data_off + data_size
    link_off = align_up(data_end, 0x4000)

    data_idx = {s["name"]: i for i, s in enumerate(datas)}

    def func_va(i):
        return text_off + i * TEXT_SLOT

    def data_va(i):
        return data_off + i * DATA_SLOT

    # ── __text ──
    text = bytearray()
    for i, s in enumerate(funcs):
        name = s["name"]
        pc = func_va(i)
        blob = bytearray(TEXT_SLOT)

        # metadata accessor：返回它对应的描述符地址
        if name.endswith("VMa"):
            desc = name[:-1] + "n"
            if desc in data_idx:
                blob[0:8] = enc_adrp_add(0, pc, data_va(data_idx[desc]))
            else:
                blob[0:8] = enc_adrp_add(0, pc, data_va(0))
            blob[8:12] = RET
        else:
            blob[0:4] = MOV_X0_0
            blob[4:8] = RET
        text += blob

    # ── __DATA_CONST ──
    data = bytearray(data_size)
    for i, s in enumerate(datas):
        base = data_va(i)
        name = s["name"]
        off = base - data_off
        if i != 0:
            if name.endswith("VMn"):
                # 名义类型描述符：flags 低位放 kind
                kind = KIND_STRUCT
                if "O" in name[-30:] or "Enum" in name:
                    kind = KIND_ENUM
                struct.pack_into("<H", data, off, kind)
            elif name.endswith("Mp"):
                struct.pack_into("<I", data, off, 0x50)     # protocol descriptor flags
            elif name.endswith(("Tb", "Tn", "Tq", "TJ")):
                struct.pack_into("<I", data, off, 0x00)     # conformance flags
            elif name.endswith(("WV", "MF")):
                struct.pack_into("<I", data, off, 0x00)
    # data[0] 作为共享兜底元数据，必须是合法 struct 记录
    struct.pack_into("<H", data, 0, KIND_STRUCT)

    # ── 符号表 ──
    strtab = bytearray(b"\x00")

    def add_str(name):
        o = len(strtab)
        strtab.extend(cstr(name))
        return o

    nlist = []
    for i, s in enumerate(funcs):
        nlist.append((add_str(s["name"]), N_SECT | N_EXT, 1, 0, func_va(i)))
    for i, s in enumerate(datas):
        nlist.append((add_str(s["name"]), N_SECT | N_EXT, 2, 0, data_va(i)))

    trie_entries = [(s["name"], func_va(i)) for i, s in enumerate(funcs)]
    trie_entries += [(s["name"], data_va(i)) for i, s in enumerate(datas)]
    trie = make_exports_trie(trie_entries)

    symtab_off = link_off
    symtab_size = len(nlist) * 16
    strtab_off = symtab_off + symtab_size
    trie_off = strtab_off + len(strtab)
    link_size = trie_off + len(trie) - link_off

    # ── load commands ──
    lcs = bytearray()

    lcs += struct.pack("<IIIIII", LC_ID_DYLIB, lc_id_size, 24, 2, 0x10000, 0x10000)
    lcs += idlib + b"\x00" * (lc_id_size - 24 - len(idlib))

    def ver(t):
        return (t[0] << 16) | (t[1] << 8) | t[2]

    # LC_BUILD_VERSION：24 字节（platform + minos + sdk + ntools=0）
    lcs += struct.pack("<IIIIII", LC_BUILD_VERSION, 24, PLATFORM_IOS,
                       ver(platform_min), ver(sdk), 0)

    def seg(name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, sects):
        b = struct.pack("<II", LC_SEGMENT_64, 72 + 80 * len(sects))
        b += name.encode().ljust(16, b"\x00")
        b += struct.pack("<QQQQ", vmaddr, vmsize, fileoff, filesize)
        b += struct.pack("<iiII", maxprot, initprot, len(sects), 0)
        for sn, saddr, ssize, soff, sflags in sects:
            b += sn.encode().ljust(16, b"\x00")
            b += name.encode().ljust(16, b"\x00")
            # addr,size,offset,align,reloff,nreloc,flags,reserved1,2,3
            b += struct.pack("<QQIIIIIIII", saddr, ssize, soff, 4, 0, 0, sflags, 0, 0, 0)
        return b

    RX = VM_PROT_READ | VM_PROT_EXECUTE
    RW = VM_PROT_READ | VM_PROT_WRITE
    lcs += seg("__TEXT", 0, text_end, 0, text_end, RX, RX,
               [("__text", text_off, text_size, text_off, 0x80000400)])
    lcs += seg("__DATA_CONST", data_off, data_size, data_off, data_size, RW, VM_PROT_READ,
               [("__const", data_off, data_size, data_off, 0)])
    lcs += seg("__LINKEDIT", link_off, link_size, link_off, link_size, VM_PROT_READ, VM_PROT_READ, [])

    # LC_DYLD_INFO_ONLY：cmd+cmdsize + 10 个 uint32 = 48? 实际 40 字节（含 size/cmd）
    # cmd,cmdsize,rebase_off,rebase_size,bind_off,bind_size,weak_bind_off,weak_bind_size,
    # lazy_bind_off,lazy_bind_size,export_off,export_size = 12 个 uint32 = 48
    lcs += struct.pack("<IIIIIIIIIIII", LC_DYLD_INFO_ONLY, 48,
                       0, 0, 0, 0, 0, 0, 0, 0, trie_off, len(trie))
    lcs += struct.pack("<IIIIII", LC_SYMTAB, 24, symtab_off, len(nlist), strtab_off, len(strtab))
    lcs += struct.pack("<II" + "I" * 18, LC_DYSYMTAB, 80,
                       0, 0,
                       0, len(nlist),
                       len(nlist), 0,
                       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    lcs += struct.pack("<IIII", LC_DYLD_EXPORTS_TRIE, 16, trie_off, len(trie))

    uuid = hashlib.md5(trie + install_name.encode()).digest()
    lcs += struct.pack("<II", LC_UUID, 24) + uuid

    ncmds = 10
    header = struct.pack("<IIIIIIII", MH_MAGIC_64, CPU_ARM64, 0,
                         MH_DYLIB, ncmds, len(lcs), FLAGS, 0)

    blob = bytearray(header)
    blob += lcs
    blob += b"\x00" * (text_off - len(blob))
    blob += text
    blob += b"\x00" * (data_off - len(blob))
    blob += data
    blob += b"\x00" * (link_off - len(blob))
    for strx, typ, sect, desc, val in nlist:
        blob += struct.pack("<IBBHQ", strx, typ, sect, desc, val)
    blob += strtab
    blob += trie

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(blob)

    return dict(path=out_path, size=len(blob), funcs=len(funcs), datas=len(datas),
                text_off=text_off, data_off=data_off, link_off=link_off,
                symbols=len(nlist), trie_len=len(trie),
                sha256=hashlib.sha256(blob).hexdigest())


def verify(path, expect):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import machopy
    import trie as trielib

    b = open(path, "rb").read()
    mi = machopy.parse(b)
    if not mi:
        print("  ✗ Mach-O 解析失败")
        return False
    ok = True
    print(f"  filetype={mi['filetype']} (6=dylib)  cputype={hex(mi['cputype'])}  "
          f"minos={mi['minos']}  platform={mi['platform']}")
    print(f"  ncmds={mi['ncmds']}  uuid={mi['uuid']}")
    if mi["filetype"] != MH_DYLIB or mi["cputype"] != CPU_ARM64:
        print("  ✗ 类型/架构不对")
        ok = False
    if mi["platform"] != "iOS" or mi["minos"] != "16.0.0":
        print("  ✗ 平台或最低版本不对")
        ok = False

    off, trie = 32, None
    for _ in range(mi["ncmds"]):
        cmd, cs = struct.unpack_from("<II", b, off)
        if cmd == LC_DYLD_EXPORTS_TRIE:
            trie = struct.unpack_from("<II", b, off + 8)
        off += cs
    got = {e["name"] for e in trielib.decode(b, trie[0], trie[1])} if trie else set()
    missing = [s for s in expect if s not in got]
    print(f"  导出 {len(got)} / 期望 {len(expect)}   缺失 {len(missing)}")
    if missing:
        for m in missing[:8]:
            print("    缺少:", m)
        ok = False
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--symbols", default="build/symbols.json")
    ap.add_argument("--out", default="build/libiOS16CompatExt.dylib")
    ap.add_argument("--install-name", default="@rpath/libiOS16CompatExt.dylib")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--report", default=None, help="把构建结果写成 JSON")
    a = ap.parse_args()

    doc = json.load(open(a.symbols))
    syms = doc["symbols"]
    info = build(syms, a.install_name, a.out)
    print("构建完成:")
    for k, v in info.items():
        print(f"  {k:<10} {v}")

    if a.report:
        os.makedirs(os.path.dirname(a.report) or ".", exist_ok=True)
        json.dump(info, open(a.report, "w"), indent=1)

    if a.verify:
        print("校验:")
        ok = verify(a.out, [s["name"] for s in syms])
        print("  结果:", "通过" if ok else "失败")
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
