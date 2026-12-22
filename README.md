# H3C Cloud Lab MCP Server (`h3c-hcl-mcp`)

面向 **H3C Cloud Lab（HCL 5.x）** 的通用 **Model Context Protocol（MCP）** 服务端，支持本地 `stdio` 与局域网 `Streamable HTTP` 双模式。

它可以将各类支持 MCP 的 AI 客户端（Antigravity、WorkBuddy、DeepSeek Harness、Claude Desktop、Cursor、Trae IDE、Windsurf、Cline、Cherry Studio、Codex CLI、Dify、Open WebUI、n8n 等）直接接入 H3C Cloud Lab，实现**一键生成 `.hcl` 实验拓扑**、**零配置自动发现设备**、**多设备并发巡检**、**安全批量下发 Comware 配置**、**全网配置备份**、**结构化连通性测试**与**免 Wireshark 真机 `.pcap` 抓包分析**。

---

## 核心特性

- **单文件 `.hcl` 一键建拓扑与原地更新（`hcl_create_topology` / `hcl_update_topology`）**
  - 默认**只生成单个可导入的 `.hcl` 文件**（不留散落的工程目录和独立 `.cfg`/`.txt` 文件），所有设备的启动配置直接嵌入该 `.hcl` 文件内的 `DeviceConfig/*.cfg`。
  - 自动分配 `device_id`、`bridge_mac` 与按网络层次（核心路由/防火墙 → 交换机/AC → PC/Server/AP）防重叠排版坐标 `(x, y)`，自动规范化接口写法（如 `g0/0` → `GE_0/0`、`s1/0` → `Ser_1/0`、`GE1/0/24` → `GE_0/24`）并检测端口冲突。
  - 后续新增/修改设备配置（支持全量替换 `replace` 或在 `return` 前无损追加 `append`）、增补设备与连线，或把实机调试好的运行配置回写保存，均通过 `hcl_update_topology` **原地更新同一个 `.hcl` 文件**。
- **零配置设备发现与多通道连接**
  - 自动扫描并定位本机 H3C Cloud Lab 安装目录、内置 `VBoxManage.exe` 以及默认工程目录（`~/hcl/projects`）。
  - 自动解析 `HCL.log` 并实时探活 HCL 5.x `SimwareClient` 暴露的本机 **Telnet 控制台转发端口**（`127.0.0.1:30001+`），自动映射为拓扑里的友好设备名（如 `MSR36-20_1`、`S6850_5`），**无需先配管理 IP** 即可直连。
  - 同时支持 **Windows 命名管道**（`\\.\pipe\...`）、**Telnet / 原始 TCP** 以及通过 VirtualBox Host-Only 管理网接入的 **SSH**（`paramiko`）。
- **专为 H3C Comware V7/V9 & VPCS 打磨的交互引擎**
  - 自动处理 `Press ENTER to get started.`、登录认证、`screen-length disable` 关闭分页、`---- More ----` 自动翻页、ANSI/NUL 字符清洗。
  - 自动过滤 Comware `info-center` 在提示符后异步输出的控制台 syslog（如 `%... PING/6/PING_STATISTICS`），避免命令假超时。
  - 下发配置时逐条检测 Comware 语法/参数报错（`% Unrecognized / Wrong / Incomplete / Ambiguous command`），无报错时默认自动执行 `save force` 保存配置并自动同步回写进对应的单个 `.hcl` 文件，同时支持异常解卡（`Ctrl+C` / `Ctrl+Z`）。
  - 自动学习设备 `sysname` 别名（例如连接 `MSR36-20_1` 识别到 `<R1>` 后，后续可直接用 `R1` 操作）。
- **真机抓包与受控报文调试（v0.3.0 新增）**
  - `hcl_capture_packets`：直接调用 VirtualBox `nictrace` 对任意运行中设备的指定接口（或全部互联接口）热抓标准 **`.pcap`** 文件，**无需安装 Wireshark / Npcap**，支持抓包期间自动触发 Ping 等流量。
  - 内置纯 Python `.pcap` 解码器（`hcl_parse_pcap`）：自动解码以太网 / 802.1Q VLAN / ARP / IPv4 / IPv6 / ICMP / OSPF / GRE（含递归解码 GRE 内层 IPv4 报文）/ TCP / UDP / STP / LLDP，以及 HCL 5.x 特有的 `0xB004` 串口 PPP 封装，生成的 `.pcap` 文件也可直接拖进 Wireshark 分析。
  - `hcl_debug_capture`：短时开启 Comware `debugging`（如 `debugging ospf packet` / `debugging ip icmp`）抓取控制面回显，结束时强制自动执行 `undo debugging all` 关闭，防刷屏卡死。
- **多设备并发与全网备份**
  - `hcl_batch_exec`：通过线程池并发向多台设备下发巡检命令，数秒内完成整网采集。
  - `hcl_backup_configs`：一键并发导出所有运行中设备的当前配置到带时间戳的 `.cfg` 目录，可选同步写回工程 `DeviceConfig/`。
- **跨客户端与跨电脑部署**
  - 标准 PEP 621 Python 包，安装后提供全局命令 `hcl-mcp`。
  - 同时支持 **`stdio`**（桌面/CLI AI 客户端）与 **`streamable-http`**（Web 平台 / 局域网跨电脑调用）。
  - 内置 **MCP Resources**（`hcl://topology`、`hcl://devices`）、**MCP Prompts** 与 `--print-config` 配置生成器。

---

## 工作原理

```mermaid
flowchart LR
    A["AI 客户端<br/>WorkBuddy / DeepSeek Harness / Antigravity /<br/>Claude / Cursor / Trae / Dify / n8n"]
    B["h3c-hcl-mcp<br/>stdio 或 Streamable HTTP"]
    C["发现与拓扑引擎<br/>VBoxManage / HCL.log / .net / .hcl"]
    D["CLI 交互引擎<br/>Comware V7/V9 & VPCS"]
    F["抓包与解包引擎<br/>VirtualBox nictrace / .pcap / debugging"]
    E["H3C Cloud Lab 5.x<br/>本机 Telnet 转发 127.0.0.1:30001+ /<br/>Named Pipe / Host-Only SSH & Telnet"]

    A <-->|MCP JSON-RPC| B
    B --> C
    B --> D
    B --> F
    C <--> E
    D <--> E
    F <--> E
```

---

## 环境要求

- **运行 HCL 的主机**：Windows 10 / 11，已安装 **H3C Cloud Lab（5.x）** 与 **Python 3.10+**
- **远程 AI 客户端（可选，通过 Streamable HTTP 连接）**：Windows / macOS / Linux 均可，无需在本机安装 HCL

---

## 安装指南

### 1. 在线安装

```bash
git clone https://github.com/KaiLeo003/hcl-mcp.git
cd hcl-mcp
pip install .            # 标准安装（覆盖 HCL Telnet 转发 / 命名管道 / 拓扑与抓包全部能力）
# pip install ".[ssh]"   # 可选：若需要通过 Host-Only 管理网走 SSH 连接设备再加装 paramiko
```

如需本地二次开发（可编辑模式）：

```bash
pip install -e .
```

安装完成后检查版本并自检 HCL 环境：

```bash
hcl-mcp --version
hcl-mcp --doctor
```

### 2. 离线安装（适用于无外网的机房/实验电脑）

先在一台**有网的电脑**上下载所有依赖包：

```bash
pip download . -d wheelhouse
```

将整个 `hcl-mcp` 目录连同 `wheelhouse/` 一起拷贝到离线电脑，执行：

```bash
pip install --no-index --find-links=wheelhouse .
```

---

## 部署到各类 AI 软件

`hcl-mcp` 内置了配置导出命令，会自动检测当前电脑的命令路径与 HCL 目录并打印即用配置：

```bash
hcl-mcp --print-config workbuddy     # 腾讯 WorkBuddy
hcl-mcp --print-config dsh           # DeepSeek Harness
hcl-mcp --print-config antigravity   # Google Antigravity
hcl-mcp --print-config claude        # Claude Desktop
hcl-mcp --print-config cursor        # Cursor
hcl-mcp --print-config trae          # Trae IDE
hcl-mcp --print-config windsurf      # Windsurf
hcl-mcp --print-config cline         # Cline / Roo Code
hcl-mcp --print-config cherry        # Cherry Studio
hcl-mcp --print-config codex         # OpenAI Codex CLI
hcl-mcp --print-config http          # Streamable HTTP（Dify / Open WebUI / n8n）
hcl-mcp --print-config all           # 一次打印全部客户端配置
```

> **提示**：只要 `hcl-mcp` 所在目录（Python `Scripts`）已在系统 `PATH` 中，`"command"` 直接写 `"hcl-mcp"` 即可；否则填入 `hcl-mcp.exe` 的完整路径。若 HCL 安装在常见路径（如 `C:\Program Files\HCL`、`D:\HCL`、`E:\HCL`），一般无需手动配置 `HCL_INSTALL_DIR` 等环境变量。

### 1. 标准 `stdio` 客户端（WorkBuddy / Antigravity / Claude / Cursor / Trae 等）

| 客户端 | 配置文件路径 / 入口 |
| :--- | :--- |
| **WorkBuddy** | `C:\Users\<用户名>\.workbuddy\mcp.json`（或 *设置 → MCP*） |
| **Antigravity** | `~/.gemini/config/mcp_config.json` |
| **Claude Desktop** | `%APPDATA%\Claude\claude_desktop_config.json` |
| **Cursor** | `~/.cursor/mcp.json`（或项目级 `.cursor/mcp.json`） |
| **Trae IDE** | *Settings → MCP → Add Manually* |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` |
| **Cline / Roo Code** | *MCP Servers → Configure MCP Servers* |
| **Cherry Studio** | *设置 → MCP 服务器 → 添加（Stdio）* |

通用配置示例：

```json
{
  "mcpServers": {
    "h3c-hcl": {
      "command": "hcl-mcp",
      "args": [],
      "env": {
        "PYTHONIOENCODING": "utf-8"
      }
    }
  }
}
```

### 2. DeepSeek Harness (`dsh`)

DeepSeek Harness 通过内置插件 `@deepseek-ai/dsh-mcp-client` 挂载 MCP Server。打开桌面端配置补丁文件 `C:\Users\<用户名>\.dsh\profiles\desktop\cordis.patch.yml`，在末尾追加 `- insert:` 块：

```yaml
- insert:
    - id: mcp-h3c-hcl
      name: "@deepseek-ai/dsh-mcp-client"
      config:
        serverName: h3c-hcl
        transport: stdio
        command: "hcl-mcp"
        args: []
        env:
          PYTHONIOENCODING: "utf-8"
```

保存后重启 DeepSeek Harness，工具会以 `mcp__h3c-hcl__*` 命名空间按需加载。

### 3. OpenAI Codex CLI

在 `~/.codex/config.toml` 中添加：

```toml
[mcp_servers.h3c-hcl]
command = "hcl-mcp"
args = []
env = { PYTHONIOENCODING = "utf-8" }
```

### 4. Streamable HTTP 模式（Dify / Open WebUI / n8n / 局域网跨电脑共享）

在**运行 HCL 的 Windows 电脑**上启动 HTTP 模式：

```bash
# 仅本机访问
hcl-mcp --transport streamable-http --host 127.0.0.1 --port 8765

# 局域网跨设备访问（建议配合 --api-key 或环境变量 HCL_MCP_API_KEY 开启 Bearer 鉴权）
hcl-mcp --transport streamable-http --host 0.0.0.0 --port 8765 --api-key "<自定义密钥>"
```

> **精简上下文模式（可选）**：对不支持工具懒加载的客户端，可加 `--profile core` 或在 `env` 中设 `HCL_MCP_PROFILE=core`，仅暴露核心 11 个高频工具以节省约 45% 每轮 Token 消耗。

在远程 AI 客户端或工作流平台中填写 MCP Endpoint：

```text
http://<HCL主机IP>:8765/mcp
```

对应 JSON 配置示例：

```json
{
  "mcpServers": {
    "h3c-hcl": {
      "url": "http://<HCL主机IP>:8765/mcp"
    }
  }
}
```

> **安全提示**：绑定 `0.0.0.0` 对局域网开放时，强烈建议设置 `--api-key` 或环境变量 `HCL_MCP_API_KEY` 开启 `Authorization: Bearer <token>` 鉴权，并可配合 `HCL_MCP_VM_SCOPE=hcl_only` 限制仅允许操作 HCL 拓扑虚拟机。

### 5. 关于豆包（Doubao）的说明

- 豆包官方桌面端/移动端 App 目前未开放自定义本地 MCP Server 接入入口。
- 如需使用豆包大模型来操作 HCL，可选择：
  1. 在 **Trae IDE** 中直接挂载本 MCP Server 并选择豆包模型；
  2. 在 **DeepSeek Harness** 或 **Cherry Studio** 中配置火山方舟（豆包）OpenAI 兼容 API，同时挂载本 MCP Server。

---

## 工具、资源与提示词清单

### MCP Tools（20 个）

| 工具名 | 功能说明 |
| :--- | :--- |
| `hcl_create_topology` | **单文件一键建拓扑**：自动排版、校验连线并默认**仅生成单个 `.hcl` 文件**（不生成散落工程目录），把所有设备启动配置直接打包进该 `.hcl` 内 |
| `hcl_update_topology` | **单 `.hcl` 原地更新**：向已有 `.hcl` 文件内替换或追加（`append`）设备配置、增删设备与连线（`add/remove_devices`、`add/remove_links`），或将运行中设备的最新配置直接回写进这同一个 `.hcl` |
| `hcl_diff_config` | **配置差异比对**：以 unified diff 对比设备运行配置与 `.hcl` 内嵌配置（或离线对比两份 `.hcl`），支持按模块过滤 |
| `hcl_capture_packets` | **接口热抓包（`.pcap`）**：免装 Wireshark 直接抓取指定接口或全部接口的实时报文并自动解码摘要，支持抓包期间联动触发流量、临时抓包自动清理（`keep_pcap=False`）与保留份数轮转（`max_saved_files`） |
| `hcl_parse_pcap` | **`.pcap` 离线解包与过滤**：对已保存的 `.pcap` 按协议（`ospf/icmp/gre/arp/tcp/udp/stp`）或 IP 过滤分析 |
| `hcl_debug_capture` | **Comware 受控调试抓包**：短时开启指定 `debugging` 收集控制面日志，结束后强制自动执行 `undo debugging all` 关闭 |
| `hcl_status` | 检查 HCL 目录、`VBoxManage`、运行中进程、活跃管道、已缓存的 `sysname` 别名与当前会话 |
| `hcl_discover_devices` | 发现运行中的 HCL / VirtualBox 设备，实时探活本机 Telnet 转发端口（`30001+`）与管道，自动过滤 `Simware_Base` |
| `hcl_get_topology` | 列出本机 HCL 工程，或解析任意工程目录 / `.net` / `.hcl` 压缩包的设备与端口互联关系 |
| `hcl_connect` | 连接设备（支持拓扑设备名、`sysname` 别名、VM 名、命名管道或 `IP:端口`；支持 `auto/telnet/pipe/tcp/ssh`） |
| `hcl_disconnect` | 断开单个或全部会话，立即释放控制台连接 |
| `hcl_send_break` | 向卡住的交互会话发送 `ctrl_c` / `ctrl_z` / `ctrl_d` / `enter` 强行解卡 |
| `hcl_exec` | 在单台设备上执行一条或多条 CLI 命令（未连接时自动建连，支持 `auto_disconnect`） |
| `hcl_batch_exec` | **并发批量执行**：多线程同时在多台（或全部开机）设备上执行命令，数秒完成全网巡检 |
| `hcl_configure` | 进入 `system-view` 批量下发配置、逐条检测 Comware 报错，无报错时默认自动执行 `save force`（VPCS 为 `save`）并自动把最新配置同步回写进对应的单个 `.hcl` 文件（支持 `save` / `sync_to_hcl` / `hcl_path` 控制） |
| `hcl_get_config` | 读取设备运行配置（支持按模块过滤），或离线读取工程 `DeviceConfig/*.cfg` 与单个 `.hcl` 文件内嵌配置 |
| `hcl_backup_configs` | **并发全网备份**：一键导出所有运行中设备的完整配置到时间戳目录（默认 `~/hcl/projects/backups/<timestamp>/`，可选同步写回工程） |
| `hcl_ping_test` | 从 Comware 设备或虚拟 PC 发起 `ping` 测试（支持 `-a` 指定源 IP 与 `-vpn-instance`），返回可达性、丢包率及 RTT 最小/平均/最大值 |
| `hcl_inspect_device` | 单设备模块化只读巡检（`base/routing/lldp/ospf/bgp/vlan/stp/arp/mac/nat/acl/vrrp`） |
| `hcl_vm_control` | 通过 `VBoxManage` 控制虚拟机电源状态（`start/stop/poweroff/reset/pause/resume`） |

### MCP Resources（2 个）

- `hcl://topology`：当前活跃 HCL 工程的完整拓扑 JSON。
- `hcl://devices`：当前开机设备与控制台接入端点列表。

### MCP Prompts（2 个）

- `h3c_troubleshoot_topology(symptom)`：全网 H3C Comware 故障排查引导模板。
- `h3c_design_lab(requirement)`：自然语言转 `.hcl` 实验拓扑设计引导模板。

---

## 使用示例

### 示例 1：一键生成实验拓扑

直接对 AI 说：
> “用 `hcl_create_topology` 建一个名为 `OSPF_Demo_Lab` 的拓扑：2 台 `MSR36-20`（`R1`、`R2`）通过 `Ser1/0` 相连，`R1 GE0/0` 接 `SW1`（`S6850`）的 `GE1/0/24`，`SW1` 的 `GE1/0/1` 和 `GE1/0/2` 各接一台 PC（`PC1`、`PC2`），并预置 `R1` 的初始接口 IP，打包成 `.hcl` 文件。”

底层调用参数示例：

```json
{
  "project_name": "OSPF_Demo_Lab",
  "devices": [
    { "name": "R1", "model": "MSR36-20" },
    { "name": "R2", "model": "MSR36-20" },
    { "name": "SW1", "model": "S6850" },
    { "name": "PC1", "model": "PC" },
    { "name": "PC2", "model": "PC" }
  ],
  "links": [
    ["R1:s1/0", "R2:s1/0"],
    ["R1:g0/0", "SW1:GE1/0/24"],
    ["SW1:GE1/0/1", "PC1"],
    ["SW1:GE1/0/2", "PC2"]
  ],
  "configs": {
    "R1": [
      "#",
      " sysname R1",
      "#",
      "interface Serial1/0",
      " ip address 10.1.1.1 24",
      "#"
    ]
  },
  "export_hcl_archive": true
}
```

#### `hcl_create_topology` 支持的设备型号

| 型号（可用别名） | 类别 | 自动排版层级 | 常用接口 |
| :--- | :--- | :--- | :--- |
| `MSR36-20`（`router`, `msr`） | 路由器 | 上层 | `GE_0/0`–`GE_0/2`, `Ser_1/0`–`Ser_4/0`, `GE_5/0`–`GE_6/1` |
| `F1090` / `F1060`（`firewall`, `fw`） | 防火墙 | 上层 | `GE_0/0`–`GE_0/23` |
| `S6850`（`switch`, `sw`, `s5800`） | 交换机 | 中层 | `GE_0/1`–`GE_0/48` |
| `AC` | 无线控制器 | 中层 | `GE_0/0`–`GE_0/23` |
| `AP` | 无线接入点 | 下层 | `GE_0/0`–`GE_0/1` |
| `PC`（`vpcs`） | 终端 | 下层 | `GE_0/1` |
| `Server` | 服务器 | 下层 | `GE_0/1` |

### 示例 2：看图建拓扑 + 自动配置连通（配合多模态 AI）

直接把实验拓扑截图/照片发给支持识图的 AI 客户端：
1. AI 自动识别图中设备、端口连线与实验要求，列出连线与 IP 规划表确认；
2. AI 调用 `hcl_create_topology` 生成 `.hcl` 工程包并预置初始 `.cfg`；
3. 用户在 HCL 中导入工程并点击启动设备；
4. AI 通过 `hcl_configure`、`hcl_batch_exec` 与 `hcl_ping_test` 完成全部配置下发、连通性验证与保存。

### 示例 3：整网排障、抓包与备份

- *“巡检当前拓扑里所有运行中的路由器和交换机，查看接口、路由表、OSPF 邻居和 Tunnel 状态，分析 Tunnel 为什么是 down 的。”*
- *“在 `R1` 和 `R2` 上配置 OSPF Area 0，确认邻接达到 `Full` 并互 ping 验证。”*
- *“修改配置前先把所有运行中设备的当前配置全量备份一份。”*
- *“在 `MSR36-20_1` 的 `Ser1/0` 和 `GE0/0` 上抓包 5 秒，期间 ping 一下 `10.1.1.2` 和 `172.16.1.1`，把抓到的 ICMP / OSPF / GRE 报文解析给我看。”*
- *“在 `R1` 上开启 `debugging ip icmp` 抓 4 秒回显，看看 ping 包有没有回包。”*

---

## 环境变量说明

所有环境变量均为**可选**，未设置时程序会自动探测系统中的常见路径：

| 环境变量 | 说明 |
| :--- | :--- |
| `HCL_INSTALL_DIR` | H3C Cloud Lab 安装目录（如 `C:\Program Files\HCL`） |
| `HCL_VBOXMANAGE` | `VBoxManage.exe` 绝对路径（默认自动优先使用 HCL 目录内置版本） |
| `HCL_PROJECTS_DIR` | HCL 工程根目录（默认 `~/hcl/projects`） |
| `HCL_MCP_PROFILE` | 工具集模式：`full`（默认，全部 20 个工具）或 `core`（核心 11 个工具，省约 45% Token） |
| `HCL_MCP_API_KEY` | 可选：HTTP 模式下开启 `Authorization: Bearer <key>` 鉴权 |
| `HCL_MCP_VM_SCOPE` | 可选：设为 `hcl_only` 时 `hcl_vm_control` 仅允许操作 HCL 拓扑虚拟机，防止误关宿主机其他 VM |
| `HCL_MCP_MAX_CAPTURES` | 可选：抓包目录自动保留的最新 `.pcap` 数量上限 |
| `HCL_MCP_MAX_BACKUPS` | 可选：默认备份目录自动保留的最新备份文件夹数量上限 |
| `HCL_MCP_LOG_LEVEL` | 可选：诊断日志级别（`DEBUG`/`INFO`/`WARNING`/`ERROR`，仅输出到 `stderr`） |
| `PYTHONIOENCODING` | Windows 下建议设为 `utf-8`，防止含中文路径或设备类别时出现编码异常 |

---

## 常见问题（FAQ）

1. **`hcl_discover_devices` 显示 0 台运行中设备？**
   - 在 HCL 里仅打开工程时，底层虚拟机处于 `poweroff` 状态。请点击 HCL 界面上的 **启动设备**，等待约 20~40 秒 Comware 启动完成后再调用。
2. **连接命名管道提示 `WinError 5 (拒绝访问)` 或 `WinError 231 (管道忙)`？**
   - HCL 5.10.x 启动路由器/交换机后，会由 `SimwareClient` 统一接管 VirtualBox 管道并转发为本机 Telnet 端口（`127.0.0.1:30001+`）。`hcl-mcp` 会自动优先通过该转发端口连接，无需直接抢占底层管道。
   - 若直连未转发的原始命名管道，请先关闭 HCL 中对应设备的命令行标签页。
3. **希望与 HCL 自带命令行窗口完全并发互不干扰？**
   - 在拓扑中拖入一个 **Host** 节点绑定 VirtualBox Host-Only 网卡，给设备配置管理 IP 并开启 Telnet/SSH，之后直接通过 `hcl_connect(device="<管理IP>", transport="ssh"|"telnet")` 连接即可。
4. **提示找不到 `VBoxManage.exe`？**
   - 在客户端 MCP 配置的 `env` 中手动指定 `HCL_INSTALL_DIR` 或 `HCL_VBOXMANAGE`，并运行 `hcl-mcp --doctor` 验证。

---

## 目录结构

```text
hcl-mcp/
├── pyproject.toml              # PEP 621 打包配置与 `hcl-mcp` 全局命令行入口（paramiko 为可选 [ssh] 依赖）
├── main.py                     # 直接运行入口
├── README.md                   # 项目说明文档
├── tests/
│   └── test_hcl_mcp.py         # 离线单元测试套件（覆盖 CLI、抓包、拓扑增删改、并发安全与鉴权）
└── hcl_mcp/
    ├── __init__.py             # 版本号定义
    ├── cli.py                  # CLI 参数：--transport / --profile / --api-key / --log-level / --print-config / --doctor
    ├── logging_utils.py        # 仅输出到 stderr 的结构化诊断日志器
    ├── server.py               # 异步 FastMCP 服务端：20 个 Tools、2 个 Resources、2 个 Prompts
    ├── discovery.py            # VBoxManage 缓存与并发探活、Win32 进程枚举、.net/.hcl 拓扑解析
    ├── topology_builder.py     # 单文件 .hcl 生成、原地流式更新（增删设备/连线、配置替换/追加与 Diff）
    ├── capture.py              # VirtualBox nictrace 热抓包与流式纯 Python .pcap 解码器
    ├── transports.py           # Windows Named Pipe、纯 Python Telnet/TCP（select + 快路径）、延迟加载 Paramiko SSH
    └── comware.py              # Comware V7/V9 & VPCS 增量交互引擎、会话池、空闲回收与 Ping 解析
```
