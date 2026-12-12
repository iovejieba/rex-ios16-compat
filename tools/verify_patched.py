#!/usr/bin/env python3
"""
verify_patched.py — 验证打过补丁的 IPA：模拟 iOS 16 上的 dyld 符号解析。

判定规则（iOS 16 视角）：
  import 指向 compat / ext      -> 该库必须真的导出这个名字
  import 指向 iOS16 系统库      -> 用 1.2（能在 iOS16 跑）的直连符号集当 oracle
  import 指向 iOS17-only 框架   -> 必须已改 weak，否则直接加载失败
"""
import sys, os, re, json, struct, zipfile, collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

import rexport


def symdefs(blob):
    mi = rexport.MachO(blob)
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off, st = 32, None
    for _ in range(ncmds):
        c, cs = struct.unpack_from("<II", blob, off)
        if c == 0x2:
            st = struct.unpack_from("<IIII", blob, off + 8)
        off += cs
    so, ns, stro, _ = st
    out = set()
    for i in range(ns):
        s = so + i * 16
        strx, typ, _, _ = struct.unpack_from("<IBBH", blob, s)
        if typ & 0xE0 or (typ & 0x0e) not in (0xe, 0x2, 0xc):
            continue
        out.add(blob[stro + strx:blob.index(b"\x00", stro + strx)].decode("utf-8", "replace"))
    return out


def _dylibs(mi):
    """统一取 (lc_cmd, path) 列表，兼容两种 MachO 实现。"""
    out = []
    for d in mi.dylibs:
        if isinstance(d, dict):
            out.append((d["cmd"], d["path"]))
        else:
            out.append((d[0], d[1]))
    return out


def _dylib_at(mi, lib):
    ds = _dylibs(mi)
    return ds[lib - 1][1] if 1 <= lib <= len(ds) else f"*{lib}*"


def imports_with_libs(blob):
    mi = rexport.MachO(blob)
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off, cf = 32, None
    weak_libs = set()
    for k in range(ncmds):
        c, cs = struct.unpack_from("<II", blob, off)
        if c == 0x80000034:
            cf = struct.unpack_from("<I", blob, off + 8)[0]
        off += cs
    base = cf
    (ver, starts, imports_off, syms_off, count, fmt, sfmt) = struct.unpack_from("<7I", blob, base)
    out = []
    for i in range(count):
        v = struct.unpack_from("<I", blob, base + imports_off + i * 4)[0]
        lib, weak, noff = v & 0xFF, (v >> 8) & 1, v >> 9
        p = base + syms_off + noff
        name = blob[p:blob.index(b"\x00", p)].decode("utf-8", "replace")
        libname = _dylib_at(mi, lib)
        out.append(dict(name=name, lib=lib, libname=libname, weak=bool(weak)))
    return mi, out


def main():
    ipa = sys.argv[1]
    compat_path = sys.argv[2]
    ext_path = sys.argv[3]
    oracle = sys.argv[4] if len(sys.argv) > 4 else None

    print(f"IPA: {ipa}")
    z = zipfile.ZipFile(ipa)
    exe_name = [n for n in z.namelist() if n.endswith("/Rex.app/Rex")][0]
    exe = z.read(exe_name)
    print(f"  主二进制 {len(exe):,} 字节")

    cdef = symdefs(open(compat_path, "rb").read())
    edef = symdefs(open(ext_path, "rb").read())
    print(f"  compat 导出 {len(cdef)}")
    print(f"  ext    导出 {len(edef)}")

    native16 = set()
    if oracle and os.path.exists(oracle):
        ob = open(oracle, "rb").read()
        omi, oimp = imports_with_libs(ob)
        native16 = {i["name"] for i in oimp}
        print(f"  oracle(1.2) 符号 {len(native16)}")

    mi, imps = imports_with_libs(exe)
    print(f"\n  主二进制 dylib 数 {len(_dylibs(mi))}  import 数 {len(imps)}")

    IOS17 = ("AppIntents", "WidgetKit", "libswiftObservation")
    hard_link_fail = []
    for lc, nm in _dylibs(mi):
        if any(x in nm for x in IOS17) and lc == rexport.DLC_DYLIB:
            hard_link_fail.append(nm)
    print(f"  iOS17-only 仍硬链接: {len(hard_link_fail)}")
    for x in hard_link_fail:
        print("    !", x)

    # 交叉 framework 定义集：FFmpeg 等符号常由同族 framework reexport
    fw_defs = {}
    fw_prefix = "Payload/Rex.app/Frameworks/"
    for n in z.namelist():
        if not n.startswith(fw_prefix) or n.endswith(".plist") or n.endswith("/"):
            continue
        parts = n[len(fw_prefix):].split("/")
        if len(parts) != 2:
            continue
        try:
            data = z.read(n)
        except Exception:
            continue
        if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != 0xFEEDFACF:
            continue
        try:
            fw_defs[parts[0]] = symdefs(data)
        except Exception:
            pass
    all_fw = set().union(*fw_defs.values()) if fw_defs else set()
    self_defs = symdefs(exe)      # 主二进制自身定义的符号
    print(f"  framework 内部定义集 {len(all_fw)} 个符号")
    print(f"  主二进制自定义 {len(self_defs)} 个符号")

    routed_compat = unresolved_compat = 0
    routed_ext = unresolved_ext = 0
    native = unresolved_native = 0
    fatal, soft = [], []

    for i in imps:
        ln = i["libname"]
        nm = i["name"]
        if "libiOS16CompatExt" in ln:
            routed_ext += 1
            if nm not in edef:
                unresolved_ext += 1
                (soft if i["weak"] else fatal).append(("ext", nm))
        elif "libiOS16Compat" in ln:
            routed_compat += 1
            if nm not in cdef:
                unresolved_compat += 1
                (soft if i["weak"] else fatal).append(("compat", nm))
        else:
            native += 1
            # 自身 framework 之间（FFmpeg 族）的符号不算系统库
            if nm in all_fw:
                continue
            # 主二进制自己定义的（本地私有符号、weak_lookup 目标）也不算
            if nm in self_defs:
                continue
            # C / ObjC 符号：oracle 只覆盖 1.2 用过的，不能据此判定 iOS16 缺失
            if not (nm.startswith("_$s") or nm.startswith("_$S")):
                continue
            if native16 and nm not in native16:
                unresolved_native += 1
                (soft if i["weak"] else fatal).append(("native", nm))

    print(f"\n  路由到 ext    : {routed_ext}  (ext 未定义 {unresolved_ext})")
    print(f"  路由到 compat : {routed_compat}  (compat 未定义 {unresolved_compat})")
    print(f"  系统库直连    : {native}  (oracle 未覆盖 {unresolved_native})")
    print(f"\n  致命（硬绑定且无定义）: {len(fatal)}")
    for k, n in fatal[:20]:
        print(f"    [{k}] {n[:88]}")
    print(f"  可容忍（weak 无定义）  : {len(soft)}")

    ok = not hard_link_fail and not fatal
    print("\n结论:", "通过" if ok else "有问题")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
