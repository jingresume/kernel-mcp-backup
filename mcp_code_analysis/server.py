#!/usr/bin/env python3
"""
Linux Kernel / U-Boot 代码分析 MCP Server
增强版：支持内核设备树、kbuild、subsystem 分析、编码规范检查

依赖：
  - ctags (universal-ctags 推荐)
  - cscope
  - scripts/checkpatch.pl (内核源码目录, 可选)

用法：
  MCP_ROOT=/path/to/kernel python3 server.py
"""

import subprocess
import os
import sys
import json
import re
from pathlib import Path
from typing import Optional

class KernelAnalysisMCP:
    """Linux Kernel / U-Boot 代码分析引擎"""

    # 内核子系统分类
    SUBSYSTEMS = {
        "arch": "体系结构/架构支持",
        "drivers": "设备驱动",
        "fs": "虚拟文件系统 (VFS)",
        "net": "网络协议栈",
        "mm": "内存管理",
        "kernel": "内核核心 (调度/同步/ptrace)",
        "init": "系统初始化",
        "block": "块设备层",
        "crypto": "加密框架",
        "security": "安全模块 (SELinux/smack)",
        "ipc": "进程间通信",
        "lib": "通用库",
        "usr": "initramfs",
        "virt": "虚拟化 (KVM/Xen)",
        "samples": "示例代码",
    }

    def __init__(self, root_path: Optional[str] = None):
        self.root = Path(root_path) if root_path else Path.cwd()
        self.checkpatch_path = self.root / "scripts" / "checkpatch.pl"

    # ========================
    # 通用辅助
    # ========================

    def run(self, cmd: str, cwd: Optional[str] = None) -> str:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True,
            cwd=cwd or str(self.root),
            timeout=60
        )
        return result.stdout + result.stderr

    def detect_codebase_type(self) -> str:
        """检测是内核还是 U-Boot"""
        if (self.root / "Kconfig").exists() and (self.root / "Makefile").exists():
            # 进一步判断
            if (self.root / " kernel ").exists() or (self.root / "mm").exists():
                return "linux_kernel"
            if (self.root / "cmd").exists() and (self.root / "common").exists():
                return "uboot"
            if (self.root / "arch").exists():
                return "linux_kernel"
        if (self.root / "include" / "config").exists():
            return "uboot"
        return "unknown"

    def get_subsystem(self, file_path: str) -> str:
        """根据文件路径判断所属子系统"""
        parts = Path(file_path).parts
        if not parts:
            return "unknown"
        top = parts[0]
        return self.SUBSYSTEMS.get(top, top)

    def get_file_context(self, file_path: str, lineno: int, radius: int = 3) -> str:
        """获取文件上下文的代码片段"""
        try:
            with open(self.root / file_path, "r", errors="ignore") as f:
                lines = f.readlines()
            start = max(0, lineno - radius - 1)
            end = min(len(lines), lineno + radius)
            snippet = []
            for i, line in enumerate(lines[start:end], start + 1):
                marker = ">>>" if i == lineno else "   "
                snippet.append(f"{marker} {i:5d} │ {line.rstrip()}")
            return "\n".join(snippet)
        except Exception:
            return ""

    def format_results(self, results: list, title: str = "") -> str:
        """格式化搜索结果为可读文本"""
        if not results:
            return "未找到结果"
        lines = []
        if title:
            lines.append(f"=== {title} ===")
        lines.append(f"共找到 {len(results)} 个结果:\n")
        for r in results:
            lines.append(f"  📄 {r['file']}:{r['line']}")
            if "declaration" in r and r["declaration"]:
                lines.append(f"     {r['declaration']}")
            if "context" in r and r["context"]:
                lines.append(f"     → {r['context']}")
            if "subsystem" in r:
                lines.append(f"     [子系统: {r['subsystem']}]")
            lines.append("")
        return "\n".join(lines)

    # ========================
    # 工具定义
    # ========================

    def tool_list(self) -> dict:
        return {
            "tools": [
                # ---- 核心搜索 ----
                {
                    "name": "find_symbol",
                    "description": "搜索符号（函数/变量/结构体/宏）的定义，支持类型过滤",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "symbol": {"type": "string", "description": "符号名，如 open, sock, file_operations"},
                            "kind": {"type": "string", "enum": ["all", "function", "variable", "struct", "enum", "macro", "typedef"], "default": "all"},
                            "file_filter": {"type": "string", "description": "文件过滤，如 '*.c', 'drivers/net/*.c'"}
                        },
                        "required": ["symbol"]
                    }
                },
                {
                    "name": "find_reference",
                    "description": "查找符号的所有引用位置（使用 cscope）",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "symbol": {"type": "string", "description": "符号名"},
                            "subsystem": {"type": "string", "description": "可选：限制在某个子系统内，如 'net', 'mm'"},
                            "max_results": {"type": "integer", "default": 30}
                        },
                        "required": ["symbol"]
                    }
                },
                {
                    "name": "grep_code",
                    "description": "用正则或关键词搜索代码，带上下文",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "pattern": {"type": "string", "description": "正则表达式或关键词"},
                            "file_filter": {"type": "string", "description": "文件过滤，如 '*.c', '*.h', 'Kconfig'"},
                            "context_lines": {"type": "integer", "default": 2, "description": "上下文行数"},
                            "max_results": {"type": "integer", "default": 50}
                        },
                        "required": ["pattern"]
                    }
                },
                # ---- 内核专用 ----
                {
                    "name": "find_kconfig",
                    "description": "搜索 Kconfig 配置项的定义、依赖、帮助文本",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "config": {"type": "string", "description": "配置项名，支持 CONFIG_ 前缀或无前缀"},
                            "show_help": {"type": "boolean", "default": True, "description": "是否显示帮助文本"}
                        },
                        "required": ["config"]
                    }
                },
                {
                    "name": "find_devicetree",
                    "description": "搜索设备树 .dts/.dtsi 文件中的节点、属性、compatible 字符串",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "node": {"type": "string", "description": "节点路径，如 '/soc/uart@1234'"},
                            "compatible": {"type": "string", "description": "compatible 字符串，如 'nvidia,tegra194-uart'"},
                            "property": {"type": "string", "description": "属性名，如 'clock-names'"},
                            "file": {"type": "string", "description": "指定文件，如 'arch/arm/boot/dts/imx6ull.dtsi'"}
                        }
                    }
                },
                {
                    "name": "find_kbuild_rule",
                    "description": "查找内核 kbuild 构建规则，支持 obj-y, lib-y, obj-m 等",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "source_file": {"type": "string", "description": "源文件名，如 'net/core/dev.c'"},
                            "kconfig": {"type": "string", "description": "Kconfig 符号名，如 'CONFIG_NET_CORE'"},
                            "target": {"type": "string", "description": "Makefile 目标名"}
                        }
                    }
                },
                {
                    "name": "call_graph",
                    "description": "分析函数调用图（向上/向下），展示调用链",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "function": {"type": "string", "description": "函数名"},
                            "direction": {"type": "string", "enum": ["down", "up", "both"], "default": "down", "description": "down=调用的函数, up=调用该函数的函数"},
                            "depth": {"type": "integer", "default": 2, "description": "递归深度"}
                        },
                        "required": ["function"]
                    }
                },
                {
                    "name": "subsystem_analysis",
                    "description": "分析指定子系统的结构：Kconfig 依赖、Makefile、关键文件",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "subsystem": {"type": "string", "description": "子系统名，如 'net', 'mm', 'drivers/gpu'"},
                            "show_deps": {"type": "boolean", "default": True, "description": "显示依赖关系"}
                        },
                        "required": ["subsystem"]
                    }
                },
                {
                    "name": "checkpatch",
                    "description": "用 checkpatch.pl 检查代码风格问题",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "file": {"type": "string", "description": "文件路径"},
                            "strict": {"type": "boolean", "default": False, "description": "严格模式"}
                        },
                        "required": ["file"]
                    }
                },
                # ---- 索引与导航 ----
                {
                    "name": "index_codebase",
                    "description": "生成/更新代码索引（ctags + cscope）",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "clean": {"type": "boolean", "default": False, "description": "清理旧索引重新生成"}
                        }
                    }
                },
                {
                    "name": "explore_directory",
                    "description": "探索目录结构，支持子系统感知",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "default": "."},
                            "depth": {"type": "integer", "default": 2}
                        }
                    }
                },
                {
                    "name": "codebase_info",
                    "description": "获取代码库基本信息（类型、版本、架构支持）",
                    "inputSchema": {"type": "object", "properties": {}}
                },
            ]
        }

    def handle_tool_call(self, name: str, arguments: dict) -> dict:
        handlers = {
            "find_symbol": self._find_symbol,
            "find_reference": self._find_reference,
            "grep_code": self._grep_code,
            "find_kconfig": self._find_kconfig,
            "find_devicetree": self._find_devicetree,
            "find_kbuild_rule": self._find_kbuild_rule,
            "call_graph": self._call_graph,
            "subsystem_analysis": self._subsystem_analysis,
            "checkpatch": self._checkpatch,
            "index_codebase": self._index_codebase,
            "explore_directory": self._explore_directory,
            "codebase_info": self._codebase_info,
        }
        if name not in handlers:
            raise ValueError(f"Unknown tool: {name}")
        return handlers[name](arguments)

    # ========================
    # 工具实现
    # ========================

    def _find_symbol(self, args: dict) -> dict:
        symbol = args["symbol"]
        kind_filter = args.get("kind", "all")
        file_filter = args.get("file_filter", "*.c")

        results = []

        # 优先用 ctags 精确查找
        ctags_out = self.run(
            f"ctags -x --tag-relative -f - '{symbol}' 2>/dev/null || true"
        )

        for line in ctags_out.strip().split("\n"):
            if not line:
                continue
            parts = line.split()
            if len(parts) < 4:
                continue
            file_path = parts[1]
            kind = parts[2]
            lineno = parts[3]
            if kind_filter != "all" and kind_filter not in kind:
                continue
            if file_filter and file_filter != "*.c" and file_filter != "*.h":
                if not Path(file_filter.replace("*", "")).parent.name:
                    pass  # 宽松过滤

            subsystem = self.get_subsystem(file_path)
            context = self.get_file_context(file_path, int(lineno))
            results.append({
                "file": file_path,
                "line": lineno,
                "kind": kind,
                "subsystem": subsystem,
                "context": context
            })

        # grep 兜底（用于未建索引的情况）
        if not results:
            grep_cmd = f"grep -rn --include='*.c' --include='*.h' -m 10 " \
                       f"'^\\s*\\("  # 函数开头
            # 简单函数定义
            grep_out = self.run(
                f"grep -rn --include='*.c' --include='*.h' -m 10 "
                f"'\\b{symbol}\\b' | head -10"
            )
            for line in grep_out.strip().split("\n"):
                if not line:
                    continue
                parts = line.split(":", 2)
                if len(parts) >= 2:
                    results.append({
                        "file": parts[0],
                        "line": parts[1],
                        "kind": "maybe_match",
                        "subsystem": self.get_subsystem(parts[0]),
                        "context": parts[2] if len(parts) > 2 else ""
                    })

        text = self.format_results(results, f"符号: {symbol}")
        return {"content": [{"type": "text", "text": text}]}

    def _find_reference(self, args: dict) -> dict:
        symbol = args["symbol"]
        subsystem = args.get("subsystem", "")
        max_results = args.get("max_results", 30)

        # 尝试 cscope（需要先建索引）
        cscope_files = list(self.root.glob("cscope.out"))
        if not cscope_files:
            # 无 cscope，用 grep
            cmd = f"grep -rn --include='*.c' --include='*.h' -m {max_results} " \
                  f"'\\b{symbol}\\b'"
        else:
            # cscope 精确查找
            self.run("cscope -d -b 2>/dev/null || true")
            cmd = f"cscope -d -L0 {symbol}"

        output = self.run(cmd)
        results = []

        for line in output.strip().split("\n"):
            if not line or len(results) >= max_results:
                break
            parts = line.split(None, 3)
            if len(parts) >= 2:
                file_path = parts[0]
                if subsystem and subsystem not in file_path:
                    continue
                lineno = parts[1] if len(parts) > 1 else ""
                context = parts[2] if len(parts) > 2 else ""
                if len(parts) > 3:
                    context += " → " + parts[3]

                results.append({
                    "file": file_path,
                    "line": lineno,
                    "kind": "reference",
                    "subsystem": self.get_subsystem(file_path),
                    "context": context
                })

        text = self.format_results(results, f"引用: {symbol}")
        return {"content": [{"type": "text", "text": text}]}

    def _grep_code(self, args: dict) -> dict:
        pattern = args["pattern"]
        file_filter = args.get("file_filter", "*.c")
        context_lines = args.get("context_lines", 2)
        max_results = args.get("max_results", 50)

        # 安全：避免注入
        safe_pattern = pattern.replace("'", "'\\''")
        cmd = f"grep -rn --include='{file_filter}' -C {context_lines} " \
              f"'{safe_pattern}' -m {max_results}"
        output = self.run(cmd)

        lines = output.strip().split("\n")[:max_results]
        text = f"=== 搜索: {pattern} (filter: {file_filter}) ===\n"
        text += f"共 {len(lines)} 条结果:\n\n"
        text += "\n".join(lines) or "未找到"

        return {"content": [{"type": "text", "text": text}]}

    def _find_kconfig(self, args: dict) -> dict:
        config = args["config"]
        show_help = args.get("show_help", True)

        # 标准化配置名
        if not config.startswith("CONFIG_"):
            config_search = f"CONFIG_{config}"
            config_plain = config
        else:
            config_search = config
            config_plain = config[7:]

        output_lines = [f"=== Kconfig: {config_plain} ===\n"]

        # 1. 查找 config 定义块
        kconfig_files = list(self.root.glob("Kconfig*"))
        for kf in kconfig_files:
            try:
                content = kf.read_text(errors="ignore")
                lines = content.split("\n")
                in_block = False
                block_lines = []
                for i, line in enumerate(lines):
                    if f"config {config_plain}" == line.strip():
                        in_block = True
                        block_start = i
                        block_lines = lines[block_start:block_start+20]
                        break

                if block_lines:
                    output_lines.append(f"\n📄 {kf.name}:")
                    output_lines.append("─" * 40)
                    for bl in block_lines[:15]:
                        output_lines.append(bl)
            except Exception:
                pass

        # 2. 查找菜单依赖引用
        dep_cmd = f"grep -rn '{config_search}' Kconfig* --include='Kconfig*' -m 20"
        dep_out = self.run(dep_cmd)
        if dep_out.strip():
            output_lines.append(f"\n\n🔗 被以下 Kconfig 引用:")
            output_lines.append(dep_out)

        # 3. 查找 Makefile 中的使用
        make_cmd = f"grep -rn '{config_search}' Makefile* Kbuild -m 10"
        make_out = self.run(make_cmd)
        if make_out.strip():
            output_lines.append(f"\n\n📦 Makefile 中的条件编译:")
            output_lines.append(make_out)

        return {"content": [{"type": "text", "text": "\n".join(output_lines)}]}

    def _find_devicetree(self, args: dict) -> dict:
        node = args.get("node", "")
        compatible = args.get("compatible", "")
        property_name = args.get("property", "")
        file_filter = args.get("file", "")

        output_lines = ["=== Device Tree 搜索 ===\n"]

        if node:
            # 搜索节点路径
            cmd = f"grep -rn '^{node}@' --include='*.dts*' -m 5"
            output = self.run(cmd)
            output_lines.append(f"节点 {node}:\n{output or '未找到'}")

        if compatible:
            # 搜索 compatible 字符串
            cmd = f"grep -rn '{compatible}' --include='*.dts*' -m 10"
            output = self.run(cmd)
            output_lines.append(f"\ncompatible = \"{compatible}\":\n{output or '未找到'}")

        if property_name:
            # 搜索属性
            cmd = f"grep -rn '{property_name}' --include='*.dts*' -m 10"
            output = self.run(cmd)
            output_lines.append(f"\n属性 {property_name}:\n{output or '未找到'}")

        if not any([node, compatible, property_name]):
            # 列出所有 .dts 文件
            dts_files = list(self.root.glob("**/*.dts*"))[:20]
            output_lines.append(f"共找到 {len(list(self.root.glob('**/*.dts*')))} 个 .dts* 文件:\n")
            for f in dts_files[:20]:
                output_lines.append(f"  📄 {f.relative_to(self.root)}")

        return {"content": [{"type": "text", "text": "\n".join(output_lines)}]}

    def _find_kbuild_rule(self, args: dict) -> dict:
        source_file = args.get("source_file", "")
        kconfig = args.get("kconfig", "")
        target = args.get("target", "")

        output_lines = ["=== Kbuild 规则 ===\n"]

        if source_file:
            # 查找源文件如何被编译
            for pattern in [
                f"grep -rn '$(obj-y)' Makefile* Kbuild */*/Makefile 2>/dev/null | grep '{source_file}' | head -10",
                f"grep -rn '{source_file}' Makefile* Kbuild 2>/dev/null | head -20",
            ]:
                out = self.run(pattern)
                if out.strip():
                    output_lines.append(f"📦 {source_file} 的构建规则:\n{out}")
                    break

            # 对应的 Kconfig
            base = Path(source_file).name.replace(".c", "")
            kcfg_out = self.run(f"grep -rn 'CONFIG_{base.upper()}' Kconfig* -m 5")
            if kcfg_out.strip():
                output_lines.append(f"\n⚙ 对应 Kconfig:\n{kcfg_out}")

        if kconfig:
            config = kconfig if kconfig.startswith("CONFIG_") else f"CONFIG_{kconfig}"
            # 查找 obj-$(CONFIG_XXX) 规则
            config_plain = config[7:]
            out = self.run(f"grep -rn '{config}' Makefile* Kbuild -m 10")
            output_lines.append(f"\n📦 {config} 的构建规则:\n{out or '未找到直接规则'}")

        if target:
            out = self.run(f"grep -n '^{target}' Makefile* Kbuild 2>/dev/null | head -20")
            output_lines.append(f"\n🎯 目标 {target}:\n{out or '未找到'}")

        return {"content": [{"type": "text", "text": "\n".join(output_lines)}]}

    def _call_graph(self, args: dict) -> dict:
        function = args["function"]
        direction = args.get("direction", "down")
        depth = args.get("depth", 2)

        # 用简单的正则分析找调用关系
        # 注意：对于真正准确的调用图，需要 clang static analyzer 或 gcc -fdump-ipa-all
        # 这里用 grep 做启发式分析

        output_lines = [f"=== 调用图: {function} ===\n"]
        max_results = 30

        if direction in ("down", "both"):
            output_lines.append("\n📥 该函数调用的函数:")
            # 找函数体
            func_out = self.run(
                f"grep -rn --include='*.c' --include='*.h' "
                f"'\\b{function}\\b' | head -5"
            )
            if func_out.strip():
                parts = func_out.split(":")
                if len(parts) >= 2:
                    file_path = parts[0]
                    lineno = parts[1]
                    # 读取函数定义周围的代码
                    ctx = self.get_file_context(file_path, int(lineno))
                    if ctx:
                        output_lines.append(f"\n定义位置: {file_path}:{lineno}\n{ctx}")

        if direction in ("up", "both"):
            output_lines.append("\n📤 调用该函数的函数:")
            call_out = self.run(
                f"grep -rln --include='*.c' "
                f"'\\b{function}\\b(' 2>/dev/null | head -10"
            )
            if call_out.strip():
                for caller_file in call_out.strip().split("\n")[:5]:
                    ctx = self.get_file_context(caller_file, 1, radius=5)
                    output_lines.append(f"\n📄 {caller_file}")

        return {"content": [{"type": "text", "text": "\n".join(output_lines)}]}

    def _subsystem_analysis(self, args: dict) -> dict:
        subsystem = args["subsystem"]
        show_deps = args.get("show_deps", True)

        output_lines = [f"=== 子系统分析: {subsystem} ===\n"]

        # 1. Kconfig
        kconfig_file = self.root / subsystem / "Kconfig"
        if not kconfig_file.exists():
            kconfig_file = self.root / subsystem.replace("/", "") / "Kconfig"
        if kconfig_file.exists():
            try:
                content = kconfig_file.read_text(errors="ignore")[:2000]
                output_lines.append(f"\n📄 Kconfig:\n{content}")
            except:
                pass

        # 2. Makefile
        makefile_file = self.root / subsystem / "Makefile"
        if not makefile_file.exists():
            makefile_file = self.root / subsystem.replace("/", "") / "Makefile"
        if makefile_file.exists():
            try:
                content = makefile_file.read_text(errors="ignore")[:1500]
                output_lines.append(f"\n\n📦 Makefile:\n{content}")
            except:
                pass

        # 3. 关键源文件
        sub_dir = self.root / subsystem
        if sub_dir.exists():
            c_files = list(sub_dir.glob("**/*.c"))[:10]
            h_files = list(sub_dir.glob("**/*.h"))[:10]
            output_lines.append(f"\n\n📁 源文件 (前10个 .c):")
            for f in c_files:
                output_lines.append(f"  📄 {f.relative_to(self.root)}")
            output_lines.append(f"\n📁 头文件 (前10个 .h):")
            for f in h_files:
                output_lines.append(f"  📄 {f.relative_to(self.root)}")

        # 4. 依赖分析
        if show_deps:
            # 找这个子系统的核心符号依赖其他子系统的地方
            deps_out = self.run(
                f"grep -rh 'EXPORT.*GPL' {subsystem}/*.c 2>/dev/null | "
                f"head -10"
            )
            if deps_out.strip():
                output_lines.append(f"\n\n🔗 导出符号:\n{deps_out}")

        return {"content": [{"type": "text", "text": "\n".join(output_lines)}]}

    def _checkpatch(self, args: dict) -> dict:
        file_path = args["file"]
        strict = args.get("strict", False)

        checkpatch = self.checkport_path
        if not checkpatch.exists():
            return {
                "content": [{
                    "type": "text",
                    "text": f"⚠️ checkpatch.pl 未找到: {checkpatch}\n"
                             "请确认已解压内核源码并设置 MCP_ROOT"
                }]
            }

        strict_flag = "--strict" if strict else ""
        cmd = f"perl {checkpatch} {strict_flag} --file {file_path}"
        output = self.run(cmd)

        # 统计警告/错误
        errors = len(re.findall(r"ERROR:", output))
        warnings = len(re.findall(r"WARNING:", output))
        check = len(re.findall(r"CHECK:", output))

        summary = f"检查结果: {errors} 错误, {warnings} 警告, {check} 检查项\n\n"
        return {"content": [{"type": "text", "text": summary + output[:3000]}]}

    def _index_codebase(self, args: dict) -> dict:
        clean = args.get("clean", False)

        msgs = []

        if clean:
            self.run("rm -f .tags cscope.out cscope.files")

        # ctags
        msgs.append("🔍 生成 ctags 索引...")
        ctags_out = self.run("ctags -R -f .tags . --tag-relative=yes 2>&1")
        if "unknown language" in ctags_out.lower():
            # universal-ctags 可能更好
            self.run("ctags-exuberant -R -f .tags . 2>/dev/null || true")
        msgs.append("✅ ctags 完成")

        # cscope
        msgs.append("🔍 生成 cscope 索引...")
        self.run("find . -name '*.c' -o -name '*.h' > cscope.files 2>/dev/null")
        cscope_out = self.run("cscope -bq 2>&1")
        msgs.append("✅ cscope 完成")

        return {"content": [{"type": "text", "text": "\n".join(msgs)}]}

    def _explore_directory(self, args: dict) -> dict:
        path = args.get("path", ".")
        depth = args.get("depth", 2)

        target = self.root / path
        if not target.exists():
            return {"content": [{"type": "text", "text": f"路径不存在: {path}"}]}

        lines = [f"=== 目录: {path} ===\n"]

        # 检测代码库类型
        cb_type = self.detect_codebase_type()
        type_names = {
            "linux_kernel": "Linux Kernel",
            "uboot": "U-Boot",
            "unknown": "未知"
        }
        lines.append(f"代码库类型: {type_names.get(cb_type, 'unknown')}\n")

        def walk(dir_path: Path, current_depth: int = 0, prefix: str = ""):
            if current_depth >= depth:
                return []
            items = []
            try:
                entries = sorted(dir_path.iterdir(), key=lambda x: (not x.is_dir(), x.name))
                for i, entry in enumerate(entries):
                    is_last = i == len(entries) - 1
                    connector = "└── " if is_last else "├── "
                    type_icon = "📂" if entry.is_dir() else "📄"
                    subsystem_desc = ""

                    # 内核子系统说明
                    if entry.is_dir() and entry.name in self.SUBSYSTEMS:
                        subsystem_desc = f"  # {self.SUBSYSTEMS[entry.name]}"
                    items.append(f"{prefix}{connector}{type_icon} {entry.name}{subsystem_desc}")

                    if entry.is_dir():
                        new_prefix = prefix + ("    " if is_last else "│   ")
                        items.extend(walk(entry, current_depth + 1, new_prefix))
            except PermissionError:
                items.append(f"{prefix}└── [权限拒绝]")
            return items

        lines.extend(walk(target))
        lines.append(f"\n总计: {len(lines)} 项")
        return {"content": [{"type": "text", "text": "\n".join(lines)}]}

    def _codebase_info(self, args: dict) -> dict:
        cb_type = self.detect_codebase_type()

        info_lines = ["=== 代码库信息 ===\n"]

        # 版本
        makefile = self.root / "Makefile"
        if makefile.exists():
            content = makefile.read_text(errors="ignore")
            version = re.search(r"VERSION\s*=\s*(\d+)", content)
            patch = re.search(r"PATCHLEVEL\s*=\s*(\d+)", content)
            sub = re.search(r"SUBLEVEL\s*=\s*(\d+)", content)
            if version:
                ver_str = f"{version.group(1)}.{patch.group(1) if patch else 0}"
                if sub:
                    ver_str += f".{sub.group(1)}"
                info_lines.append(f"版本: Linux {ver_str}" if cb_type == "linux_kernel" else f"版本: {ver_str}")

        info_lines.append(f"类型: {cb_type}")
        info_lines.append(f"根目录: {self.root}")

        # 架构支持
        arch_dir = self.root / "arch"
        if arch_dir.exists():
            archs = [d.name for d in arch_dir.iterdir() if d.is_dir() and not d.name.startswith('.')]
            info_lines.append(f"\n支持的架构 ({len(archs)}个):")
            info_lines.append(", ".join(sorted(archs)[:15]))
            if len(archs) > 15:
                info_lines.append(f"...  还有 {len(archs)-15} 个")

        # 关键文件存在性
        key_files = {
            "Kconfig": "主配置",
            "Makefile": "主 Makefile",
            "Kbuild": "内核构建系统",
            "README": "README",
            "CREDITS": "贡献者",
        }
        info_lines.append("\n关键文件:")
        for fname, desc in key_files.items():
            exists = (self.root / fname).exists()
            icon = "✅" if exists else "❌"
            info_lines.append(f"  {icon} {fname} ({desc})")

        # 子系统
        if cb_type == "linux_kernel":
            info_lines.append("\n子系统:")
            for sub, desc in sorted(self.SUBSYSTEMS.items()):
                exists = (self.root / sub).exists()
                icon = "✅" if exists else "  "
                info_lines.append(f"  {icon} {sub}/  {desc}")

        return {"content": [{"type": "text", "text": "\n".join(info_lines)}]}


# ========================
# MCP 协议入口
# ========================

def handle_request(request: dict) -> dict:
    method = request.get("method")
    params = request.get("params", {})

    root = os.environ.get("MCP_ROOT", str(Path.cwd()))
    mcp = KernelAnalysisMCP(root)

    if method == "tools/list":
        return {"result": mcp.tool_list()}
    elif method == "tools/call":
        tool = params.get("name")
        arguments = params.get("arguments", {})
        result = mcp.handle_tool_call(tool, arguments)
        return {"result": result}
    elif method == "initialize":
        return {
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "kernel-code-analysis", "version": "2.0.0"}
            }
        }
    elif method == "notifications/initialized":
        return {"result": None}
    else:
        return {"error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
            response = handle_request(request)
            if response:
                print(json.dumps(response, ensure_ascii=False), flush=True)
        except Exception as e:
            import traceback
            print(json.dumps({"error": {"code": -32603, "message": str(e)}}), flush=True)


if __name__ == "__main__":
    main()
