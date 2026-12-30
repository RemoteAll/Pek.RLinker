#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""机械对账：C#（E:\\GitHub\\linker） vs Rust（本仓库）—— 防「靠用户使用时才发现不一致」。

跑法：python tools\\audit-parity.py            （默认 C# 根 E:\\GitHub\\linker\\src）
      python tools\\audit-parity.py --cs <dir> --out artifacts\\parity-audit.md

三类机械比对（每条都给证据位置，判「缺失」不靠猜）：
  A. 信令消息 id：C# `*MessengerIds.cs` 的 `const ushort X = N` vs Rust 里 `pub const X: u16 = N`
     （值相同就算对上；同值不同名也算对上，只提示）。
  B. HTTP API：C# `*ApiController` 的 public 方法（动作名） vs agent `web.rs` 的 `"/api/<区>/<动作>"` 字符串。
  C. 同步/去中心化提供者名：C# `ISync` 实现（`GetNames`）与 `IDecenter.Name` vs Rust 的 `SYNC_NAMES` / `DECENTER_NAME_*`。

输出 markdown 报告 + 控制台摘要（C# 有而 Rust 无的条目最需要看）。
"""
import os
import re
import sys
import io
import glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CS_SRC = r"E:\GitHub\linker\src"


def read(p):
    try:
        with io.open(p, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def rust_files():
    pats = [
        os.path.join(ROOT, "crates", "*", "src", "**", "*.rs"),
        os.path.join(ROOT, "crates", "*", "src", "*.rs"),
    ]
    out = []
    for p in pats:
        out.extend(glob.glob(p, recursive=True))
    return sorted(set(out))


# ---------------- A. 信令消息 id ----------------
def cs_messenger_ids():
    """C# 的 id 表是枚举：`public enum XxxMessengerIds : ushort { Min = 1000, Name = 1001, ... }`。"""
    out = {}
    for p in glob.glob(os.path.join(CS_SRC, "**", "*MessengerIds.cs"), recursive=True):
        src = read(p)
        rel = os.path.relpath(p, CS_SRC)
        m = re.search(r"enum\s+(\w+)\s*:\s*ushort\s*\{(?P<body>[^}]*)\}", src, re.S)
        if m:
            for e in re.finditer(r"(\w+)\s*=\s*(\d+)", m.group("body")):
                out[e.group(1)] = (int(e.group(2)), rel)
            continue
        for e in re.finditer(r"const\s+ushort\s+(\w+)\s*=\s*(\d+)", src):
            out[e.group(1)] = (int(e.group(2)), rel)
    return out


def rust_const_ids():
    """Rust 里所有 `pub const NAME: u16 = N;`（含十六进制）→ [(name, value, file)]。
    ★ 按列表收集（不能以名为键：不同模块会重名，如 relay 与 updater 都有 `UPDATE_FORWARD`）。"""
    out = []
    for p in rust_files():
        for m in re.finditer(
            r"pub\s+const\s+([A-Z0-9_]+)\s*:\s*u16\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*;", read(p)
        ):
            out.append((m.group(1), int(m.group(2), 0), os.path.relpath(p, ROOT)))
    return out


# ---------------- B. HTTP API ----------------
def cs_api_controllers():
    out = []
    for p in glob.glob(os.path.join(CS_SRC, "**", "*ApiController.cs"), recursive=True):
        src = read(p)
        cls = os.path.basename(p)[: -len(".cs")]
        if not re.search(r"class\s+%s\b" % re.escape(cls), src):
            continue
        area = cls[: -len("ApiController")]
        for m in re.finditer(r"public\s+(?:async\s+)?[\w<>\[\],\.\?]+\s+(\w+)\s*\(", src):
            name = m.group(1)
            if name in ("ToString", "Equals", "GetHashCode", "GetType", cls):
                continue
            out.append((area, name, os.path.relpath(p, CS_SRC)))
    return out


def rust_http_paths():
    paths = set()
    for p in rust_files():
        for m in re.finditer(r'"(/api/[A-Za-z0-9_\-/]+)', read(p)):
            paths.add(m.group(1).rstrip("/").lower())
    return paths


# ---------------- C. ISync / IDecenter 名 ----------------
def cs_sync_names():
    out = {}
    for p in glob.glob(os.path.join(CS_SRC, "**", "*.cs"), recursive=True):
        src = read(p)
        m = re.search(r"class\s+(\w+)\s*:\s*[^\{]*\bISync\b", src)
        if not m:
            continue
        for s in re.finditer(r'(?:Name|GetName\(\))\s*(?:=>|\{\s*return)\s*"([^"]+)"', src):
            out[s.group(1)] = os.path.relpath(p, CS_SRC)
    # ISync 的名字也可能是类名（C# `SyncTreansfer` 用 GetName()）
    return out


def cs_decenter_names():
    out = {}
    for p in glob.glob(os.path.join(CS_SRC, "**", "*.cs"), recursive=True):
        src = read(p)
        if not re.search(r":\s*IDecenter\b", src):
            continue
        for m in re.finditer(r'Name\s*=>\s*"([^"]+)"', src):
            out[m.group(1)] = os.path.relpath(p, CS_SRC)
    return out


def main():
    global CS_SRC
    out_md = os.path.join(ROOT, "artifacts", "parity-audit.md")
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == "--cs" and i + 1 < len(args):
            CS_SRC = args[i + 1]
        if a == "--out" and i + 1 < len(args):
            out_md = args[i + 1]

    L = []
    W = L.append
    W("# C# ↔ Rust 机械对账报告")
    W("")
    W("由 `tools/audit-parity.py` 生成；C# 源：`%s`。" % CS_SRC)
    W("")

    # A
    cs_ids = cs_messenger_ids()
    rs_ids = rust_const_ids()
    rs_by_val = set(v for _, v, _ in rs_ids)
    miss_a = []
    for n, (v, f) in sorted(cs_ids.items(), key=lambda kv: kv[1][0]):
        if n == "_" or v in rs_by_val:
            continue
        miss_a.append((n, v, f))
    W("## A. 信令消息 id（C# `*MessengerIds.cs` 共 %d 条；Rust `pub const …: u16` 共 %d 条）" % (len(cs_ids), len(rs_ids)))
    W("")
    W("- C# 有、Rust 无同值常量：**%d 条**" % len(miss_a))
    for n, v, f in miss_a:
        W("  - `%s = %d`（%s）" % (n, v, f))
    extra_vals = sorted(rs_by_val - set(v for v, _ in cs_ids.values()))
    W("- Rust 独有（C# 无同值）u16 常量值：%s" % (", ".join(str(x) for x in extra_vals) if extra_vals else "无"))
    W("")

    # B
    cs_api = cs_api_controllers()
    rs_paths = rust_http_paths()
    blob = "\n".join(sorted(rs_paths))
    miss_b = []
    for area, name, f in cs_api:
        a_low = area.lower()
        n_low = name.lower()
        hit = any((("/api/%s/%s" % (a_low, n_low)) in p) or (p.endswith("/%s/%s" % (a_low, n_low)))
                  for p in rs_paths)
        if not hit:
            # 宽容：同区里出现同名动作（例如 /api/tuntap/xxx 的区名不同）
            hit = re.search(r"/%s\b" % re.escape(n_low), blob) is not None and re.search(
                r"/%s\b" % re.escape(a_low), blob
            ) is not None
        if not hit:
            miss_b.append((area, name, f))
    W("## B. HTTP API（C# `*ApiController` 共 %d 个动作）" % len(cs_api))
    W("")
    W("- 未在 Rust `/api/...` 里找到同名路由：**%d 条**（需人工判断是命名差异还是真缺）" % len(miss_b))
    for area, name, f in miss_b:
        W("  - `%s.%s`（%s）" % (area, name, f))
    W("")

    # C
    cs_sync = cs_sync_names()
    cs_dec = cs_decenter_names()
    agent_rs = read(os.path.join(ROOT, "crates", "rlinker-agent", "src", "web.rs"))
    core_dc = read(os.path.join(ROOT, "crates", "rlinker-core", "src", "decenter_signal.rs"))
    W("## C. ISync / IDecenter 提供者名")
    W("")
    W("- C# `IDecenter.Name`：%s" % ", ".join("`%s`" % k for k in sorted(cs_dec)))
    dc_miss = [k for k in cs_dec if ('"%s"' % k) not in core_dc and ('"%s"' % k) not in agent_rs]
    W("  - Rust 未出现：%s" % (", ".join("`%s`" % k for k in dc_miss) if dc_miss else "无"))
    W("- C# `ISync` 名字：%s" % (", ".join("`%s`" % k for k in sorted(cs_sync)) if cs_sync else "（未解析到）"))
    sync_miss = [k for k in cs_sync if ('"%s"' % k) not in agent_rs]
    if cs_sync:
        W("  - Rust 未出现：%s" % (", ".join("`%s`" % k for k in sync_miss) if sync_miss else "无"))
    W("")

    txt = "\n".join(L)
    os.makedirs(os.path.dirname(out_md), exist_ok=True)
    with io.open(out_md, "w", encoding="utf-8", newline="\n") as f:
        f.write(txt + "\n")
    print("PARITY REPORT ->", out_md)
    print("A: cs_ids=%d missing=%d" % (len(cs_ids), len(miss_a)))
    print("B: cs_api=%d missing=%d" % (len(cs_api), len(miss_b)))
    print("C: decenters=%d missing=%d ; sync=%d missing=%d"
          % (len(cs_dec), len(dc_miss), len(cs_sync), len(sync_miss)))


if __name__ == "__main__":
    main()
