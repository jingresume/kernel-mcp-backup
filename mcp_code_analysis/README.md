# Linux Kernel / U-Boot 代码分析 MCP Server

## v2.0 新功能

- 支持 Linux Kernel 和 U-Boot 自动检测
- 设备树 (.dts/.dtsi) 分析
- Kbuild 构建规则查找
- 内核子系统感知（arch, mm, net, fs, drivers 等）
- 调用图分析
- checkpatch.pl 代码风格检查
- 代码上下文智能显示

## 依赖

```bash
# 必须
sudo apt install exuberant-ctags cscope

# 可选（checkpatch 需要）
# 解压一份 Linux 内核源码，设置 MCP_ROOT 指向它
```

## 配置

编辑 `~/.claude/settings.json`:

```json
{
  "mcpServers": {
    "kernel-analysis": {
      "command": "python3",
      "args": ["/home/jing/kernel/mcp_code_analysis/server.py"],
      "env": {
        "MCP_ROOT": "/path/to/你的/kernel/or/uboot"
      }
    }
  }
}
```

## 工具列表

| 工具 | 说明 | 示例问题 |
|------|------|---------|
| `find_symbol` | 搜索符号定义（函数/变量/结构体/宏） | "`open` 在哪定义的？" |
| `find_reference` | 查找所有引用，支持子系统过滤 | "哪些文件调用了 `sock_sendmsg`？" |
| `grep_code` | 正则搜索代码 | "搜索所有包含 `init_task` 的 .c 文件" |
| `find_kconfig` | Kconfig 定义、依赖、帮助文本 | "CONFIG_NET_CORE 依赖哪些选项？" |
| `find_devicetree` | 设备树节点、compatible、属性 | "找 'nvidia,tegra194' 的设备树节点" |
| `find_kbuild_rule` | Kbuild 构建规则，obj-y / obj-m | "net/core/dev.c 如何被编译进内核？" |
| `call_graph` | 函数调用图（向上/向下） | "分析 `do_execve` 的调用链" |
| `subsystem_analysis` | 子系统结构分析（Kconfig + Makefile） | "分析 drivers/gpu 子系统" |
| `checkpatch` | 代码风格检查 | "帮我检查 mm/page_alloc.c 的风格" |
| `index_codebase` | 生成 ctags + cscope 索引 | "重建索引" |
| `explore_directory` | 目录探索，含内核子系统标注 | "显示 drivers 目录结构" |
| `codebase_info` | 代码库基本信息（类型、版本、架构） | "这是什么代码库？支持哪些架构？" |

## 初始化索引（建议一次性执行）

```bash
cd /path/to/kernel-or-uboot
ctags -R -f .tags .
find . -name '*.c' -o -name '*.h' > cscope.files
cscope -bq
```

## checkpatch 配置（可选）

checkpatch.pl 需要一份 Linux 内核源码：

```bash
# 从 https://www.kernel.org 下载内核源码，解压
# MCP_ROOT 设为该目录，或指向实际工作的内核目录
```
