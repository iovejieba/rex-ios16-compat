# rex-ios16-compat

为 **Rex（tv.rexnow.app）1.3** 生成 iOS 16 兼容层。

Rex 1.3 的 `MinimumOSVersion` 是 18.0，直接装到 iOS 16 会因缺少符号而
`Symbol not found` 崩溃。作者的 1.2 版本用了一个手写的
`libiOS16Compat.dylib` 解决了这个问题；本项目把这个方案移植到 1.3。

---

## 原理

作者的兼容层不是运行时 Hook，而是**链接期重定向**：

1. 在主二进制的 `LC_CODE_SIGNATURE` 之前插入
   `LC_LOAD_DYLIB @rpath/libiOS16Compat.dylib`
2. 改写 `LC_DYLD_CHAINED_FIXUPS` 的 import 表，把 iOS 17+ 才有的符号的
   `lib_ordinal` 指向 compat 库
3. 把 iOS 16 上不存在的 framework 从 `LOAD_DYLIB` 改成 `LOAD_WEAK_DYLIB`

本仓库负责第 3 步所需的**符号内容**：生成一个新的 dylib
`libiOS16CompatExt.dylib`，补上 1.3 相对 1.2 新增的 444 个符号。

## 为什么不需要 Mac

桩函数只做 `mov x0, #0 ; ret`，**不引用任何外部符号**。因此：

- 链接时不需要 iOS SDK（`-undefined dynamic_lookup` 即可）
- 更进一步，连链接器都不需要——本项目直接用 Python 写 Mach-O 字节

`tools/mkdylib.py` 就是这个生成器。CI 里额外跑一条
`clang + ld64.lld` 的交叉编译路径做对照（`tools/gen_asm.py`）。

## 目录

```
tools/
  trie.py             LC_DYLD_EXPORTS_TRIE 编解码（对真库反推验证）
  mkdylib.py          纯 Python 生成 arm64 iOS dylib
  gen_asm.py          生成等价的 arm64 汇编（CI 对照路径）
  selfcheck.py        结构断言：段/LC/导出/symtab 一致性
  compare_dylibs.py   比较两条路径的导出集
  machopy.py          Mach-O 解析
  gen_manifest.py     从符号清单生成 data/symbols.json
  rexport.py          给主二进制打补丁（本地用，需要 IPA）
data/
  symbols.json        444 个待补符号清单
  build_report.json   基线构建结果（用于 CI 可复现性比对）
  libiOS16CompatExt.dylib   预构建产物
.github/workflows/
  build-compat.yml
```

## 本地构建

```bash
python tools/mkdylib.py --symbols data/symbols.json \
    --out build/libiOS16CompatExt.dylib --verify
python tools/selfcheck.py build/libiOS16CompatExt.dylib data/symbols.json
```

## 符号清单怎么来的

对 1.2（已兼容）和 1.3（待适配）两个 IPA 做主二进制 import 差分：

- 1.2 的 import 表减去重定向到 compat 的部分 = iOS 16 本来就有的符号（oracle）
- 1.3 的 import 表减去上述 oracle、再减去 1.2 已有的 compat 覆盖 = 缺口
- 剔除镜像内部引用（`*WEAK_LOOKUP*`）和 framework 间交叉引用

结果：8431 条 import 中 444 条需要在 iOS 16 上补，其中
272 个函数、172 个数据对象。

## 使用流程

1. 下载本仓库的 `libiOS16CompatExt.dylib`
2. 放进 `Rex.app/Frameworks/`
3. 用 `tools/rexport.py` 给 1.3 主二进制打补丁（插入 LC + 重定向 import）
4. `Info.plist` 的 `MinimumOSVersion` 改成 16.0
5. 整体重签（`codesign -f -s - --deep`），装到 iOS 16 设备

## 已知限制

- 桩函数返回 0/nil，调用到**有语义**的 API 时会表现异常（不是崩溃就是功能缺失）
- 需要按崩溃日志逐步把关键 API 换成真实现，见 `docs/` 下的分期计划
- iOS 16 上 `AppIntents` 整个框架不存在，相关功能只能降级
