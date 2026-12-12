#!/usr/bin/env python3
"""
patch_ipa.py — 一键把 iOS16 兼容补丁打到 Rex 1.3 IPA 上。

做的事:
  1. 解开 IPA
  2. 主二进制插入 LC_LOAD_DYLIB @rpath/libiOS16Compat.dylib + libiOS16CompatExt.dylib
  3. 重定向 import 到 compat 库
  4. 弱链接 iOS17-only framework
  5. 拷入 compat 两个 dylib
  6. Info.plist MinimumOSVersion -> 16.0
  7. 重新打包

注意：解压出来的二进制仍需在 macOS/越狱环境用 codesign/ldid 重签才能安装。
"""
import sys, os, re, struct, json, zipfile, shutil, argparse, plistlib, io, csv

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

import rexport

COMPAT = "@rpath/libiOS16Compat.dylib"
COMPAT_EXT = "@rpath/libiOS16CompatExt.dylib"
IOS17_ONLY = ("AppIntents", "WidgetKit", "libswiftObservation")


def symdefs_of(path):
    """读 Mach-O 的已定义符号集合。"""
    b = open(path, "rb").read()
    ncmds = struct.unpack_from("<I", b, 16)[0]
    off, st = 32, None
    for _ in range(ncmds):
        c, cs = struct.unpack_from("<II", b, off)
        if c == 0x2:
            st = struct.unpack_from("<IIII", b, off + 8)
        off += cs
    so, ns, stro, _ = st
    out = set()
    for i in range(ns):
        s = so + i * 16
        strx, typ, _, _ = struct.unpack_from("<IBBH", b, s)
        if typ & 0xE0 or (typ & 0x0e) not in (0xe, 0x2, 0xc):
            continue
        out.add(b[stro + strx:b.index(b"\x00", stro + strx)].decode("utf-8", "replace"))
    return out


def insert_dylib(mo, path_str):
    """在 LC_CODE_SIGNATURE 前插入一条 LC_LOAD_DYLIB。返回其 ordinal。"""
    for k, d in enumerate(mo.dylibs, 1):
        if d["path"] == path_str:
            return k
    p = path_str.encode() + b"\x00"
    p += b"\x00" * ((8 - len(p) % 8) % 8)
    cmdsize = 24 + len(p)
    if mo.lc_end + cmdsize > mo.first_sect_off:
        raise SystemExit(f"LC 空间不足（需要 {cmdsize}，剩余 {mo.first_sect_off - mo.lc_end}）")

    csig = None
    off = 32
    for _ in range(mo.ncmds):
        cmd, cs = struct.unpack_from("<II", mo.b, off)
        if cmd == rexport.LC_CODE_SIGNATURE:
            csig = off
            break
        off += cs
    at = csig if csig is not None else mo.lc_end
    tail = mo.lc_end - at

    lc = bytearray(cmdsize)
    struct.pack_into("<II", lc, 0, rexport.DLC_DYLIB, cmdsize)
    struct.pack_into("<I", lc, 8, 24)
    struct.pack_into("<II", lc, 12, 2, 0x10000)
    struct.pack_into("<I", lc, 20, 0x10000)
    lc[24:24 + len(p)] = p

    mo.b[at + cmdsize:at + cmdsize + tail] = mo.b[at:at + tail]
    mo.b[at:at + cmdsize] = lc

    mo.ncmds += 1
    mo.sizeofcmds += cmdsize
    struct.pack_into("<I", mo.b, 16, mo.ncmds)
    struct.pack_into("<I", mo.b, 20, mo.sizeofcmds)
    mo.lc_end += cmdsize
    mo.dylibs = []
    mo._scan()
    return mo.compat_ordinal_idx(path_str)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ipa", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--compat-dir", required=True, help="含 libiOS16Compat.dylib 的目录")
    ap.add_argument("--ext", required=True, help="libiOS16CompatExt.dylib 路径")
    ap.add_argument("--worklist", default="work/1.3_port_worklist.csv")
    ap.add_argument("--manifest", default=None,
                    help="ext 库的符号清单（默认自动找 data/symbols_v2.json）")
    ap.add_argument("--min-os", default="16.0")
    a = ap.parse_args()

    tmp = os.path.join(os.path.dirname(a.out) or ".", "_ipa_tmp")
    if os.path.exists(tmp):
        shutil.rmtree(tmp)
    print("解包 ...")
    with zipfile.ZipFile(a.ipa) as z:
        z.extractall(tmp)

    app = None
    for dp, dirs, _ in os.walk(os.path.join(tmp, "Payload")):
        for d in dirs:
            if d.endswith(".app"):
                app = os.path.join(dp, d)
                break
        if app:
            break
    if not app:
        raise SystemExit("找不到 .app")
    print("  app:", app)

    exe = os.path.join(app, "Rex")
    print("读主二进制 ...")
    mo = rexport.MachO(rexport.rd(exe))
    print(f"  原始 ncmds={mo.ncmds}  slack={mo.first_sect_off - mo.lc_end}")

    # ext 清单优先
    ext_json = a.manifest
    if not ext_json:
        for cand in ("build/symbols_v3.json", "repo/data/symbols_v3.json",
                     "repo/data/symbols_v2.json", "data/symbols.json"):
            if os.path.exists(cand):
                ext_json = cand
                break
    if not ext_json or not os.path.exists(ext_json):
        raise SystemExit("找不到 ext 库的符号清单（--manifest 指定）")
    ext_names = {s["name"] for s in json.load(open(ext_json, encoding="utf-8"))["symbols"]}
    print(f"  ext 清单: {ext_json}  ({len(ext_names)} 个符号)")

    # 目标符号：只处理确实需要改指向的。
    # native-ok = 1.2 强绑定直连过，iOS16 确实有，绝不能动。
    targets, needweak = set(), set()
    if os.path.exists(a.worklist):
        for row in csv.DictReader(open(a.worklist, encoding="utf-8")):
            if row["route"] in ("native-ok", "self-framework", "already-compat"):
                continue
            targets.add(row["name"])
            needweak.add(row["name"])

    print("插入 load commands ...")
    ord_compat = insert_dylib(mo, COMPAT)
    ord_ext = insert_dylib(mo, COMPAT_EXT)

    # iOS16 上 Swift overlay 是独立 dylib；新 SDK 把它们并进 framework 了。
    # 1.2 的补丁就是靠追加这三条 LC_LOAD_DYLIB + 改 import 指向解决的。
    OVERLAYS = {
        "libswiftUIKit": "/usr/lib/swift/libswiftUIKit.dylib",
        "libswiftNetwork": "/usr/lib/swift/libswiftNetwork.dylib",
        "libswiftPhotosUI": "/usr/lib/swift/libswiftPhotosUI.dylib",
    }
    ord_overlay = {}
    for key, path in OVERLAYS.items():
        ord_overlay[key] = insert_dylib(mo, path)
    print(f"  libiOS16Compat    ordinal={ord_compat}")
    print(f"  libiOS16CompatExt ordinal={ord_ext}")
    for k, v in ord_overlay.items():
        print(f"  {k:<18} ordinal={v}")

    # 分流：ext 负责 1.3 新增缺口，compat 只负责 1.2 时代已有的覆盖
    ext_targets = targets & ext_names
    compat_targets = (targets - ext_targets)
    # 已判定为 iOS16 原生就有的符号：保持原样，既不路由也不改 weak。
    dropped = set()
    for cand in ("build/symbols_v3.json", "repo/data/symbols_v3.json",
                 "repo/data/symbols_v2.json"):
        if os.path.exists(cand):
            dropped = {n for n in json.load(open(cand, encoding="utf-8"))
                       .get("dropped_native", [])}
            break
    if dropped:
        ext_targets -= dropped
        compat_targets -= dropped
        needweak -= dropped
        print(f"  保持直连系统库（iOS16 原生）: {len(dropped)} 个")
    # 兜底：compat 里确实有定义、且在候选清单内的符号，也一并指向 compat。
    compat_defs = symdefs_of(os.path.join(a.compat_dir, "libiOS16Compat.dylib"))
    rescue = {n for n in targets
              if n in compat_defs and n not in ext_targets and n not in dropped}
    compat_targets |= rescue
    if rescue:
        print(f"  兜底补指向 compat: {len(rescue)} 个")

    # 排除镜像内私有符号：它们靠 weak_lookup 在运行时按名字找，
    # 由主二进制自己定义，绝不能改指向 compat（compat 里没有也永远不会有）。
    keep_intra = {n for n in (ext_targets | compat_targets)
                  if re.search(r"33_[0-9A-F]{20,}LL", n)}
    if keep_intra:
        print(f"  保留镜像内私有引用: {len(keep_intra)} 个（不改指向）")
        ext_targets -= keep_intra
        compat_targets -= keep_intra
        needweak -= keep_intra

    print("弱链接 iOS17-only framework ...")
    changed = mo.weaken_ios17_frameworks()
    for c in changed:
        print("  ", c)

    print("降低 LC_BUILD_VERSION minos ...")
    mv = tuple(int(x) for x in a.min_os.split(".")) + (0, 0, 0)
    old_minos = mo.lower_minos(mv[:3])
    if old_minos is not None:
        print(f"  minos: {old_minos >> 16}.{(old_minos >> 8) & 0xff}.{old_minos & 0xff}"
              f" -> {mv[0]}.{mv[1]}.{mv[2]}")
    else:
        print("  未找到 LC_BUILD_VERSION / VERSION_MIN_IPHONEOS")

    print("重定向 import ...")
    m1, w1, _ = rexport.patch_imports(mo, compat_targets, ord_compat, needweak - ext_targets)
    m2, w2, _ = rexport.patch_imports(mo, ext_targets, ord_ext, needweak & ext_targets)

    # 把 overlay 符号从 framework 拨回 /usr/lib/swift/ 下的 overlay dylib
    ovl_map = {"libswiftUIKit": set(), "libswiftNetwork": set(), "libswiftPhotosUI": set()}
    ovl_file = "work/overlay_map.json"
    if os.path.exists(ovl_file):
        for e in json.load(open(ovl_file, encoding="utf-8")):
            key = e["overlay"].replace(".dylib", "")
            if key in ovl_map:
                ovl_map[key].add(e["sym"])
    m3 = 0
    for key, syms in ovl_map.items():
        if syms and ord_overlay.get(key):
            mm, _, _ = rexport.patch_imports(mo, syms, ord_overlay[key], set())
            m3 += mm
    print(f"  -> compat: {m1}   -> ext: {m2}   -> overlay: {m3}   新增 weak: {w1 + w2}")

    rexport.wr(exe, bytes(mo.b))
    print("  主二进制已写出")

    # 其余 Mach-O（appex / framework）也要降 minos + 弱链接 iOS17 库
    mv = tuple(int(x) for x in a.min_os.split(".")) + (0, 0, 0)
    lowered = []
    for dp, _, fs in os.walk(app):
        for f in fs:
            p = os.path.join(dp, f)
            if p == exe or f.endswith((".plist", ".json", ".png", ".jpg", ".car")):
                continue
            try:
                if os.path.getsize(p) < 4096:
                    continue
                with open(p, "rb") as fh:
                    head = fh.read(4)
                if head != b"\xcf\xfa\xed\xfe":
                    continue
                sub = rexport.MachO(rexport.rd(p))
                touched = sub.lower_minos(mv[:3]) is not None
                if sub.weaken_ios17_frameworks():
                    touched = True
                if touched:
                    rexport.wr(p, bytes(sub.b))
                    lowered.append(os.path.relpath(p, app))
            except Exception:
                continue
    if lowered:
        print(f"  其他 Mach-O 处理（minos + 弱链接）: {len(lowered)} 个")
        for x in lowered[:10]:
            print("   ", x)

    # 拷入 dylib
    fw = os.path.join(app, "Frameworks")
    os.makedirs(fw, exist_ok=True)
    shutil.copy2(os.path.join(a.compat_dir, "libiOS16Compat.dylib"),
                 os.path.join(fw, "libiOS16Compat.dylib"))
    shutil.copy2(a.ext, os.path.join(fw, "libiOS16CompatExt.dylib"))

    # Info.plist
    ip = os.path.join(app, "Info.plist")
    d = plistlib.load(open(ip, "rb"))
    old = d.get("MinimumOSVersion")
    d["MinimumOSVersion"] = a.min_os
    with open(ip, "wb") as f:
        plistlib.dump(d, f)
    print(f"  MinimumOSVersion: {old} -> {a.min_os}")

    # 打包
    print("重新打包 ...")
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with zipfile.ZipFile(a.out, "w", zipfile.ZIP_DEFLATED) as z:
        for dp, _, fs in os.walk(tmp):
            for f in fs:
                full = os.path.join(dp, f)
                rel = os.path.relpath(full, tmp)
                z.write(full, rel)
    shutil.rmtree(tmp)

    print(f"\n完成: {a.out}  ({os.path.getsize(a.out):,} 字节)")
    print("注意: 需要在 macOS/越狱环境重签 (codesign -f -s - --deep 或 ldid -S) 才能安装")


if __name__ == "__main__":
    main()
