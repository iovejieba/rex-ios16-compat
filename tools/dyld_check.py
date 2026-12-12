#!/usr/bin/env python3
"""
dyld_check.py — 模拟 dyld 装载，找出会在 iOS16 上被拒的库。

复刻 dyld 的判定：
  1. 硬链接（LC_LOAD_DYLIB）的库如果 iOS16 没有  -> Library missing，直接 kill
  2. 二进制 minos > 16.0                          -> dyld 报 "built for iOS X newer"
  3. 弱链接（LC_LOAD_WEAK_DYLIB）的库缺失        -> 允许，符号解析为 NULL

iOS16 有 / 没有 的清单，用 1.2（能在 iOS16 跑）的真实链接关系当基准。
"""
import sys, os, zipfile, struct, json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

import rexport

LC_LOAD = 0xC
LC_WEAK = 0x80000018
LC_REEXPORT = 0x8000001F
LC_UPWARD = 0x80000023


def dylibs_of(blob):
    """返回 [(cmd, path)]"""
    mi = rexport.MachO(blob)
    out = []
    for d in mi.dylibs:
        out.append((d["cmd"], d["path"]))
    return out


def build_version(blob):
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cs = struct.unpack_from("<II", blob, off)
        if cmd == 0x32:
            plat, minos, sdk, nt = struct.unpack_from("<IIII", blob, off + 8)
            return (minos >> 16, (minos >> 8) & 0xFF, minos & 0xFF), plat
        if cmd == 0x25:
            v = struct.unpack_from("<I", blob, off + 8)[0]
            return (v >> 16, (v >> 8) & 0xFF, v & 0xFF), 2
        off += cs
    return None, None


def main():
    target_ipa = sys.argv[1]
    oracle_ipa = sys.argv[2]          # 1.2，能在 iOS16 跑
    os_dir = sys.argv[3] if len(sys.argv) > 3 else None

    # ---- 从 1.2 求出「iOS16 上有哪些系统库」 ----
    zo = zipfile.ZipFile(oracle_ipa)
    o_exe = zo.read([n for n in zo.namelist() if n.endswith("/Rex.app/Rex")][0])
    o_dylibs = dylibs_of(o_exe)
    # 1.2 里硬链接的库 = iOS16 确定存在
    exists16 = {p for c, p in o_dylibs if c == LC_LOAD}
    # 1.2 里弱链接的库 = 可能存在也可能不存在
    weak16 = {p for c, p in o_dylibs if c == LC_WEAK}
    print(f"oracle(1.2): 硬链接 {len(exists16)} 个库，弱链接 {len(weak16)} 个")
    print("  1.2 弱链接（说明 iOS16 不保证有）:")
    for p in sorted(weak16):
        print("    ", p)

    # ---- 检查目标 ----
    z = zipfile.ZipFile(target_ipa)
    names = z.namelist()
    machos = []
    for n in names:
        if n.endswith("/") or n.endswith((".plist", ".json", ".png", ".jpg", ".car",
                                           ".ttf", ".s", ".txt", ".metallib", ".js",
                                           ".html", ".webp", ".srt", ".strings")):
            continue
        try:
            data = z.read(n)
        except Exception:
            continue
        if len(data) >= 4 and data[:4] == b"\xcf\xfa\xed\xfe":
            machos.append((n, data))

    print(f"\n目标 IPA: {len(machos)} 个 Mach-O")

    hard_missing = []
    minos_high = []
    weak_missing_ok = []

    for n, data in machos:
        mv, plat = build_version(data)
        if mv and mv > (16, 0, 0):
            minos_high.append((n, mv))

        for cmd, path in dylibs_of(data):
            if path.startswith("@") or path.startswith("/usr/lib/"):
                pass
            in_apple = path.startswith("/System/Library/")
            if not in_apple:
                continue
            if cmd in (LC_LOAD, LC_REEXPORT, LC_UPWARD):
                if path not in exists16:
                    # 1.2 里没有硬链接过 -> iOS16 不保证存在
                    hard_missing.append((n, path))
            elif cmd == LC_WEAK:
                if path not in exists16:
                    weak_missing_ok.append((n, path))

    # 去重
    hard_missing = sorted(set(hard_missing))
    minos_high = sorted(set(minos_high))

    print(f"\n=== 1. 硬链接但 iOS16 可能没有的库（会被 dyld kill）: {len(hard_missing)} ===")
    seen = set()
    for n, p in hard_missing:
        if p in seen:
            continue
        seen.add(p)
        print(f"   {p}    (引用者 {n.split('/')[-1]})")

    print(f"\n=== 2. minos 仍高于 16.0 的二进制: {len(minos_high)} ===")
    for n, mv in minos_high:
        print(f"   {mv[0]}.{mv[1]}.{mv[2]}  {n.split('/')[-1]}")

    print(f"\n=== 3. 弱链接且 iOS16 无（允许）: {len(set(p for _, p in weak_missing_ok))} ===")
    for p in sorted(set(p for _, p in weak_missing_ok)):
        print("   ", p)

    ok = not hard_missing and not minos_high
    print("\n结论:", "通过" if ok else "会被 dyld 拒绝")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
