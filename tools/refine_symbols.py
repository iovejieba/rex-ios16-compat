#!/usr/bin/env python3
"""
refine_symbols.py — 修正 oracle 误判，产出 v2 符号清单。

问题：用「1.2 没 import 过」当作「iOS 16 没有」，对 C / ObjC 符号是错的。
C API 和大部分 ObjC 类在 iOS 16 早就存在，只是 1.2 没用。

策略：
  - C 函数 / 全局变量         → 保留 native（不路由、不桩）
  - ObjC 类（不在已知新增表） → 保留 native
  - ObjC 类（已知 iOS17+）    → 路由到 ext
  - Swift 符号                → 保持原路由（不路由会导致 dyld 启动失败）
"""
import sys, os, json, collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

# 确认是 iOS 17 及以上才有的 ObjC 类（其余 ObjC 类一律视为 iOS16 已有）
NEW_OBJC = {
    "_OBJC_CLASS_$_VNGenerateForegroundInstanceMaskRequest",   # iOS 17
    "_OBJC_CLASS_$_VNInstanceMaskObservation",                 # iOS 17
    "_OBJC_CLASS_$_UIContentUnavailableView",                  # iOS 17
    "_OBJC_CLASS_$_ASWebAuthenticationSessionCallback",        # iOS 17.4
    "_OBJC_METACLASS_$_VNGenerateForegroundInstanceMaskRequest",
    "_OBJC_METACLASS_$_VNInstanceMaskObservation",
    "_OBJC_METACLASS_$_UIContentUnavailableView",
    "_OBJC_METACLASS_$_ASWebAuthenticationSessionCallback",
}

# Swift 运行时里 iOS 17 才加入的函数（不是类型，必须桩成函数）
NEW_RUNTIME_FUNC = {
    "_swift_taskGroup_addPending",
}


def is_swift(n):
    return n.startswith("_$s") or n.startswith("_$S")


def is_objc_class(n):
    return n.startswith("_OBJC_CLASS_$_") or n.startswith("_OBJC_METACLASS_$_")


def must_keep(n):
    """判断这个符号是否真的需要桩：iOS16 上不存在 → 必须补。"""
    if is_swift(n):
        return True
    if is_objc_class(n):
        return n in NEW_OBJC
    if n in NEW_RUNTIME_FUNC:
        return True
    return False


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "data/symbols.json"
    dst = sys.argv[2] if len(sys.argv) > 2 else "data/symbols_v2.json"

    doc = json.load(open(src, encoding="utf-8"))
    syms = doc["symbols"]

    keep, drop = [], []
    for s in syms:
        n = s["name"]
        if must_keep(n):
            # ObjC 类必须当数据符号（要导出 _OBJC_CLASS_$_XXX 这个指针本身）
            if is_objc_class(n):
                s = dict(s, kind="data")
            keep.append(s)
        else:
            drop.append(s)

    print(f"原始 {len(syms)}")
    print(f"  保留（需桩）      {len(keep)}")
    print(f"  剔除（native 已有）{len(drop)}")

    print("\n剔除的 C / ObjC 符号（改回直连系统库）:")
    for s in drop:
        print(f"   {s['name']}   [{s['family']}]")

    out = dict(total=len(keep),
               kinds=dict(collections.Counter(s["kind"] for s in keep)),
               families=dict(collections.Counter(s["family"] for s in keep)),
               symbols=keep,
               dropped_native=[s["name"] for s in drop])
    json.dump(out, open(dst, "w"), indent=1)
    print(f"\n写出 {dst}")


if __name__ == "__main__":
    main()
