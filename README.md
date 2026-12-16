# Snort 中文控制面板

一个面向中文用户的 Snort 2.9 Windows 图形前端：**单文件、零依赖、内置安装器**，双击就能把 Snort 装好并开始抓包分析。

> **仅供学习与研究使用，禁止任何商业用途与付费转售。** 请只在你自己拥有或已获得明确书面授权的网络环境中使用。

Windows 上的 Snort 只有命令行，输出全是英文规则名，配置还是 Linux 路径，新手基本卡在第一步。这个面板把「部署 → 启动抓包 → 看告警 → 看流量构成」串成一个界面，不需要 Python、不需要运行时、不需要额外服务。

![主界面](docs/images/screenshot-merged.png)

## 下载

**当前版本 v1.8.3** · 5.72 MB

- 仓库内：`release/v1.8.3/SnortChsPanel.exe`
- GitHub Release：见本仓库右侧 **Releases** 页，附件同名

```
SHA256: 1E7713859BA113A7F44EC1728497998FB24CAC6BAA9F4FC54A118A035008ECE5
```

```powershell
Get-FileHash .\SnortChsPanel.exe -Algorithm SHA256
```

## 快速开始

> 完整图文步骤（带每步的解释）见 **[使用教程.md](使用教程.md)**。

1. 双击 `SnortChsPanel.exe`
2. 若未检测到 Snort，程序会提示「是否需要现在一键部署」→ 选**是**
3. 选择安装目录（默认 `C:\Snort`）→ 点**开始安装**
4. 装完自动校验，通过后直接点**▶ 开始监听**

安装包内已包含原版 Snort 2.9.20-WIN64 完整文件（3.9 MB），无需联网下载 Snort。

## 功能

### 部署

- **一键部署**：内置原版 Snort 2.9.20-WIN64，自动解压、补齐规则文件、生成 Windows 可用配置、跑 `snort -T` 校验
- **配置自动转换**：把官方 Linux 版 `snort.conf` 转成 Windows 版——路径改相对 `etc`、注释已移除的 `ftp_telnet`、注释缺失的规则、`dynamicpreprocessor` 改绝对路径、按本机网卡填 `HOME_NET`
- **路径含中文自动建联接**：安装路径带中文时自动用 `mklink /J` 建无中文入口（需管理员）
- **覆盖保护**：目标目录已有 `snort.exe` 时先确认

### 检测与修复

- **环境自检（13 项）**：系统位数、权限、主程序、版本、位数一致性、安装路径、动态库、依赖文件、规则文件、配置内容、已移除预处理器、动态库路径、抓包驱动、可用网卡
- **抓包链路自检**：识别 VMware NAT / 仅主机 / VirtualBox / Hyper-V 虚拟交换机 / Npcap 仅管理员限制，直接告诉你「为什么看不到攻击机的流量」以及怎么处理
- **配置一致性检查**：每次启动监听前比对 `dynamicpreprocessor` 绝对路径、`HOME_NET`、`iis_unicode_map` 与本机是否匹配，换机器 / 换目录 / 换网段后弹窗提示并可就地修正

### 监控

- **全中文界面**：表头、按钮、提示、告警级别全部中文
- **告警中文解释**：内置约 50 条常见规则短语词表，`ICMP ping detected` 显示为「检测到 ICMP Ping 探测」，未收录的保留原文不瞎猜
- **流量协议占比**：TCP / UDP / ICMP / 其他，按**全部报文**统计（不是只统计命中规则的报文）
- **实时速率曲线**：左轴每秒报文数（PPS）、右轴每秒告警数，滚动保留 60 秒，标题给出当前值与峰值
- **端口 TOP5**：按告警目标端口聚合，带中文服务名，按次数比例绘制
- **告警溯源**：双击任意告警，看该 IP 的历史告警、方向判定、对端信息
- **日志自动轮转**：`alert.ids` 超过上限（默认 50 MB，`设置.ini` 可改）时自动归档为 `alert-yyyyMMdd-HHmmss.ids`
- **依赖检测**：启动时检查 .NET / Npcap / Snort，缺失时顶部提示栏引导安装
- **报错中文化**：14 类常见启动错误翻译成单句中文

## 界面预览

### 环境自检

![环境自检](docs/images/screenshot-envcheck.png)

自动核对 13 项环境条件（安装路径、配置内容、动态库、抓包驱动、可用网卡等），发现问题可直接「一键修复并生成配置」。

### 一键部署

![一键部署](docs/images/screenshot-deploy.png)

程序内嵌原版 Snort 2.9.20-WIN64，无需另外下载。安装时自动把 Linux 版配置改写成 Windows 可用，并按本机网卡填写 `HOME_NET`。

## 系统要求

| 项目 | 要求 |
|---|---|
| 系统 | Windows 10 / 11（64 位） |
| 运行时 | .NET Framework 4.8（Win10 1809+ 自带） |
| 抓包驱动 | Npcap（安装时可选一并安装，或自带安装包） |
| 权限 | 普通用户可运行；抓全流量、创建目录联接需管理员 |

## 关于内置的第三方组件

`SnortChsPanel.exe` 内嵌了：

- **Snort 2.9.20-WIN64**（GPLv2）— 安装时解压到目标目录
- **Npcap 1.82 安装程序** — 仅在用户勾选「同时安装 Npcap」时释放并运行

**Npcap 免费版许可证不允许再分发。** 如果你要分发本程序，请自行移除内嵌的 `npcap.exe`，改为提示用户从 <https://npcap.com/> 下载。

仓库源码中不包含这两个二进制文件，构建时由 `build.ps1` 从本地路径内嵌。

## 从源码构建

```powershell
# 需要放在 assets\ 下：
#   snort.zip    原版 Snort 2.9.20-WIN64 目录压缩包
#   npcap.exe    Npcap 安装程序
.\build.ps1
```

使用 Windows 自带的 `csc.exe`（.NET Framework 4.x），无需 Visual Studio。

## 已知限制

- 规则集默认为空（仅 `local.rules`），需要在 [snort.org](https://www.snort.org/downloads) 注册后下载 community rules 放进 `rules\` 目录，再点「环境自检 → 一键修复」重新生成配置，104 条规则 include 才会启用
- 虚拟机的 NAT 模式下，攻击机流量已被改写成网关地址，物理网卡看不到，需改桥接或直连虚拟网卡监听
- 只解析 `-A fast` 文本告警，不含 payload 还原
- 同一时刻只支持一个监听实例
- 不做日志内容解析以外的取证分析

## 许可证

[PolyForm Noncommercial License 1.0.0](LICENSE)——允许个人学习、研究、修改与分发，**禁止任何商业用途**。

## 免责声明

详见 [DISCLAIMER.md](DISCLAIMER.md)。使用者需自行确保在合法授权范围内使用，作者不对任何滥用行为负责。

## 更新记录

见 [CHANGELOG.md](CHANGELOG.md)。
