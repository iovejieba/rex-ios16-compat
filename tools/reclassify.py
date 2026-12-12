#!/usr/bin/env python3
"""
reclassify.py — 用 1.2 的 weak 标记重做分类。

关键洞察：1.2 的作者已经用 weak import 精确标注了「iOS16 上没有」的符号。
这比「1.2 有没有 import 过」可靠得多。

iOS16 上确定不存在，满足任一：
  A. 1.2 里 route 到 libiOS16Compat        （作者手写 shim）
  B. 1.2 里 weak=True                      （作者标了「可能没有」）
  C. 1.2 里完全没有 + 1.3 硬绑定的 Swift 符号（新 API）
iOS16 上确定存在：
  D. 1.2 里 weak=False 且未 route 到 compat
"""
import sys, os, csv, json, collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

import verify_patched as vp


def load_imports(path):
    b = open(path, "rb").read()
    mi, imps = vp.imports_with_libs(b)
    return {i["name"]: i for i in imps}


def main():
    i12 = load_imports("work/1.2/Payload/Rex.app/Rex")
    i13 = load_imports("work/1.3/Payload/Rex.app/Rex")

    cdef = vp.symdefs(open("1.2.IOS16兼容/libiOS16Compat.dylib", "rb").read())

    # --- 建立 iOS16 缺失集合 ---
    missing16 = set()
    for n, i in i12.items():
        routed = "libiOS16Compat" in i["libname"]
        if routed or i["weak"]:
            missing16.add(n)

    # 1.2 已知存在（强绑定、非 compat）
    exists16 = {n for n, i in i12.items()
                if not i["weak"] and "libiOS16Compat" not in i["libname"]}

    print(f"1.2 import {len(i12)}")
    print(f"  iOS16 确定缺失（weak 或 compat 路由）: {len(missing16)}")
    print(f"  iOS16 确定存在（强绑定直连）        : {len(exists16)}")

    # --- 分类 1.3 ---
    need = []          # 必须补 shim
    native = []        # 原生可用
    compat_ok = []     # compat 已有

    for n, i in i13.items():
        routed_compat = "libiOS16Compat" in i["libname"]
        if routed_compat:
            compat_ok.append(n)
            continue
        if n in missing16:
            need.append(n)
        elif n in exists16:
            native.append(n)
        else:
            # 1.2 完全没有：Swift 符号按新 API 处理，C 符号视为原生
            if n.startswith("_$s") or n.startswith("_$S"):
                if i["weak"]:
                    native.append(n)   # 已 weak，崩不了
                else:
                    need.append(n)
            else:
                native.append(n)

    print(f"\n1.3 import {len(i13)}")
    print(f"  必须补 shim        : {len(need)}")
    print(f"  原生可用           : {len(native)}")
    print(f"  已在 compat        : {len(compat_ok)}")

    # --- need 里 compat 已覆盖的 ---
    covered = [n for n in need if n in cdef]
    uncovered = [n for n in need if n not in cdef]
    print(f"\n  其中 compat 已定义 : {len(covered)}")
    print(f"  compat 未定义（要新做）: {len(uncovered)}")

    fam = collections.Counter()
    for n in uncovered:
        fam[i13[n]["libname"].split("/")[-1]] += 1
    print("\n  要新做的符号按来源:")
    for k, v in fam.most_common(20):
        print(f"    {v:>4}  {k}")

    # 导出新的 worklist
    rows = []
    for n, i in i13.items():
        if "libiOS16Compat" in i["libname"]:
            route = "already-compat"
        elif n in need:
            route = "reuse-compat" if n in cdef else "NEEDS-NEW-SHIM"
        else:
            route = "native-ok"
        rows.append(dict(name=n, lib=i["libname"], route=route,
                         weak=int(i["weak"]), binds=0))

    with open("work/worklist_v2.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["name", "lib", "route", "weak", "binds"])
        w.writeheader()
        w.writerows(rows)
    print("\n写出 work/worklist_v2.csv")

    json.dump(dict(need=sorted(uncovered), covered=sorted(covered)),
              open("work/reclass.json", "w"), indent=1)


if __name__ == "__main__":
    main()
