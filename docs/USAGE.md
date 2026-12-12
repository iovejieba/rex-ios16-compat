# 使用流程

把 Rex 1.3 做成能装进 iOS 16 的版本，一共五步。

## 0. 准备

需要的输入：

| 文件 | 说明 |
|---|---|
| `Rex_1.3_TF.ipa` | 1.3 原始包（TestFlight 构建） |
| `libiOS16Compat.dylib` | 作者 1.2 版本里的兼容库 |
| `libiOS16CompatExt.dylib` | 本仓库生成的新增补库（`data/` 下） |
| `1.3_port_worklist.csv` | 符号分流表 |

## 1. 打补丁

```bash
python tools/patch_ipa.py \
  --ipa Rex_1.3_TF.ipa \
  --out Rex_1.3_ios16.ipa \
  --compat-dir /path/to/compat \
  --ext data/libiOS16CompatExt.dylib \
  --worklist 1.3_port_worklist.csv
```

脚本会做：

1. 主二进制在 `LC_CODE_SIGNATURE` 之前插入两条 `LC_LOAD_DYLIB`
   （compat 与 ext，ordinal 分别是 119、120）
2. 把 `AppIntents` / `WidgetKit` / `libswiftObservation` 改成弱链接
3. 重定向 import：431 条 → compat，442 条 → ext
4. 保留 6 条 KSPlayer 镜像内私有符号不动（它们靠 weak_lookup）
5. `MinimumOSVersion` 改成 16.0
6. 重新打包

预期输出：

```
  原始 ncmds=138  slack=2120
  libiOS16Compat    ordinal=119
  libiOS16CompatExt ordinal=120
  兜底补指向 compat: 431 个
  保留镜像内私有引用: 6 个（不改指向）
   -> compat: 431   -> ext: 442   新增 weak: 428
  MinimumOSVersion: 18.0 -> 16.0
```

## 2. 校验

```bash
python tools/verify_patched.py Rex_1.3_ios16.ipa \
  libiOS16Compat.dylib data/libiOS16CompatExt.dylib \
  1.2/Rex.app/Rex
```

第四个参数是 1.2 的主二进制，当作「iOS 16 到底有哪些符号」的 oracle。

必须看到：

```
  路由到 ext    : 442  (ext 未定义 0)
  路由到 compat : 431  (compat 未定义 0)
  系统库直连    : 7558  (oracle 未覆盖 0)
  致命（硬绑定且无定义）: 0
  可容忍（weak 无定义）  : 0
结论: 通过
```

## 3. 重签（必须在 macOS 或越狱设备）

补丁改动了主二进制，原来的 `_CodeSignature` 全部失效。三种方式任选：

```bash
# 有 Apple 开发者证书
codesign -f -s "Apple Development: xxx" --deep Rex.app

# 无证书，仅自签（需越狱或用 AltStore/Sideloadly）
ldid -S Rex.app/Rex
codesign -f -s - --deep Rex.app

# 只签两个新加的 dylib（如果其余没坏）
codesign -f -s - Rex.app/Frameworks/libiOS16Compat.dylib
codesign -f -s - Rex.app/Frameworks/libiOS16CompatExt.dylib
```

## 4. 安装

越狱设备直接 `scp` + `uicache`，或打包成 ipa 用 TrollStore 装。
非越狱设备需要 AltStore / Sideloadly 自签安装。

## 5. 看日志定位问题

装上后如果崩，抓日志：

```bash
idevicesyslog | grep -i rex
# 或
log stream --predicate 'process == "Rex"' --level debug
```

按崩溃点决定下一步：

| 崩溃特征 | 处理 |
|---|---|
| `Symbol not found` | 说明还有漏掉的符号，补进 `data/symbols.json` 重新生成 |
| 某功能点了没反应 | 桩函数返回 0 导致的静默失败，找到对应符号写实现 |
| `EXC_BAD_ACCESS` 在 Swift runtime | 元数据记录不合法，检查 `VMn`/`Mp` 的 flags |

## 关于符号清单

`data/symbols.json` 里 444 个符号分两类：

- **function（272）**：桩函数 `mov x0,#0 ; ret`，其中 `VMa` 结尾的返回对应描述符地址
- **data（172）**：64 字节占位，首字写入合法的 metadata kind

要加符号：

```bash
# 编辑清单后重新生成
python tools/mkdylib.py --symbols data/symbols.json \
  --out build/libiOS16CompatExt.dylib --verify
```

## 关于 CI

仓库的 workflow 跑两条路径：

1. **纯 Python**：直接生成 Mach-O，无需任何 Apple 工具
2. **clang + ld64.lld**：Linux 上交叉编译对照

两条路径的导出集必须完全一致（CI 里有断言）。这样能确认
Python 生成的字节在格式上没写错。

第一条路径是主线：因为它不依赖 SDK 和链接器，本地就能跑。
