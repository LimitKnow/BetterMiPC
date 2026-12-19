# BetterMiPC

面向 **小米电脑管家 `6.0.0.39` 和 `6.0.2.30`**（Windows x64）的独立开源界面精简美化与后台服务清理工具，主体使用 Rust 编写，提供原生图形界面（Slint）与命令行（CLI）双端入口。

![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?style=flat-square)
![Target](https://img.shields.io/badge/Target-XiaomiPCManager%206.0.0.39%20%2F%206.0.2.30-FF6900?style=flat-square)
![Rust](https://img.shields.io/badge/Rust-Edition%202024-DEA584?style=flat-square)
![License](https://img.shields.io/badge/License-GPL--3.0--or--later-2EA043?style=flat-square)

> **BetterMiPC v1.0.6 支持小米电脑管家 `6.0.0.39` 和 `6.0.2.30`。** 仅这两个精确版本可在核验通过后使用本机模式。新版的验证范围与升级顺序见[版本兼容与下载指引](#版本兼容与下载指引)。下方截图来自 v1.0.3，实际界面以当前版本为准。`v1.0.5` 起内置「4. 升级助手」标签页，详见[升级与恢复指南](docs/upgrade-recovery.md)。`v1.0.6` 新增只读系统前置预检、B2 驻留进程提醒/确认与毒 `.reg` 脱困命令。请从 [GitHub Releases](https://github.com/LimitKnow/BetterMiPC/releases) 下载已发布版本，并使用同批次的 `SHA256SUMS.txt` 核对文件，也可[从源码构建](#从源码构建与验证)。
>
> 推荐预设会删除部分 Windows 服务和计划任务，并默认启用登录守护。工具会跳过受保护的核心服务和文件，但不能保证妙享桌面、小米互传或跨端剪贴板在所有环境下都正常。执行前请备份重要数据，阅读[操作与恢复](#操作与恢复)和[风险说明](DISCLAIMER.md)。

---

## 版本兼容与下载指引

### 1. 版本对照

| BetterMiPC 版本 | 支持的小米电脑管家版本 | 说明 |
|---|---|---|
| `v1.0.5` ～ `v1.0.6` | **`6.0.0.39`、`6.0.2.30`** | Windows x64。新增版本已用小米签名安装包解出的原件做离线验证，内置 `6.0.0.39 → 6.0.2.30` 升级助手；`v1.0.6` 加固服务待删检测、还原继承 ACL 与脱困工具 |
| `v1.0.0` ～ `v1.0.4` | **`6.0.0.39`** | 使用 `6.0.2.30` 时请升级 BetterMiPC |

> **验证范围**　`6.0.2.30` 已在隔离副本验证界面补丁、OSD、预设切换和文件还原。未在该版本的真实安装上验证 Windows 服务、计划任务、重启、托盘和手机互联。应用补丁会校验对应原件的 SHA-256，同版本不同构建可能被拒绝。详见[适配记录](docs/compatibility-6.0.2.30.md)。

### 2. 如何查看本机管家版本号

任选其一即可：
- 在小米电脑管家内打开「设置 → 关于」查看版本号；
- 打开安装目录 `C:\Program Files\MI\XiaomiPCManager\`，查看其中的版本子目录名（应为 `6.0.0.39` 或 `6.0.2.30`）；
- 右键主程序 `XiaomiPCManager.exe` → **属性** → **详细信息**，查看 **文件版本** 是否和版本目录一致。

### 3. 下载方式

- **BetterMiPC 本体**：请从 [GitHub Releases](https://github.com/LimitKnow/BetterMiPC/releases) 下载对应版本，并使用同页面同批次的 `SHA256SUMS.txt` 核对摘要（或参考下文[从源码构建](#从源码构建与验证)）。
- **小米电脑管家**　优先从[小米官网](https://pc.mi.com/pc-manager-help)获取适用于设备的版本。官网可能提供其他版本。请核对文件和签名，第三方合集里的每个程序都需要分别确认来源。
- **小米电脑管家 `6.0.0.39`（第三方/社区历史版本分流）**：[夸克网盘分享链接](https://pan.quark.cn/s/ae8ce1b1bcf5)（外部第三方网盘链接，不由本项目托管、维护或分发；如链接失效请自行通过官方渠道获取或关注后续适配）。

> **安全与验签提醒（运行前必看）**：本仓库不包含任何小米官方二进制文件，亦不对外部第三方网盘文件的可用性与完整性作担保。下载完成后、**运行或安装前**，请务必右键安装包 → **属性** → **数字签名**，确认签名有效且签名者为 **「北京小米智能科技有限公司」**，并在 **详细信息** 中核对版本；也可在 PowerShell 中执行（替换尖括号占位符为实际文件名）：
>
> ```powershell
> Get-AuthenticodeSignature .\<下载的安装包文件名>.exe | Select-Object Status, @{N='Subject';E={$_.SignerCertificate.Subject}}
> (Get-Item .\<下载的安装包文件名>.exe).VersionInfo | Select-Object FileVersion, ProductVersion
> ```
>
> 部分封装安装程序的版本字段可能与解包后主程序略有差异，安装完成后请再按上方第 2 步核对 `XiaomiPCManager.exe` 文件版本与目录名一致，且在支持列表中。

### 4. 版本不匹配或升级时怎么办

- **版本不在支持列表或安装核验失败**：GUI 会自动降级为离线模式（禁用服务、任务、注册表与互联修复），CLI 系统模式会直接拒绝执行。**请勿通过手动修改文件夹名绕过**（程序会同时校验 Windows 安装登记、PE 文件版本资源与小米离线数字签名）。如需支持新版本，可在 GitHub Issues 反馈目标版本号。
- **从 `6.0.0.39` 升级到 `6.0.2.30` 前**，请在「4. 升级助手」（或 `BetterMiPC_CLI.exe upgrade check` / `prepare`）保存升级前快照，再执行「还原修改」或 `BetterMiPC_CLI.exe revert`。如提示待重启，重启后复核，确认无待恢复项再升级。已经直接覆盖安装且遇到跨版本提示时，请使用「4. 升级助手」核对、归档旧保险箱并启用新版独立保险箱，切勿自行改名、混用或清空。详见[升级与恢复指南](docs/upgrade-recovery.md)。

---

## 程序界面预览

### 1. 界面精简（13 处独立「保留 / 隐藏 / 移除」控制）

![界面精简标签页（13 处保留/隐藏/移除控制）](docs/images/gui_ui_tab.png)

### 2. 后台服务与双层互联自愈（含核心互联白名单锁定、`micont_service` 体检与登录守护）

![后台服务与互联标签页（含 micont_service 体检、双层互联自愈与 B1/B2 治理）](docs/images/gui_services_tab.png)

### 3. 执行日志与隔离保险箱管理（含永久清空二次确认）

![执行日志与隔离保险箱标签页（含 v1.0.3 执行日志与清空保险箱二次确认）](docs/images/gui_logs_tab.png)

---

## 核心特性

- **13 处界面元素独立三态控制（`保留` / `隐藏` / `移除`）**
  - **隐藏模式**：前端采用 A1 外挂 CSS/JS 隐藏并自适应重排；控制中心采用 A3 BAML 原生 `Visibility="Collapsed"` + 窗口高度 `568px → 468px` 收紧，减少空白区域。
  - **移除模式**：前端额外采用 A2 从 `dist/static/js/main.js` 源码级剔除路由、组件与后台轮询定时器；控制中心与后端扫描额外采用 A3 纯 Rust ECMA-335 IL 重定位补丁停用初始化。
- **自适应自然排版（支持深色 / 浅色双主题）**
  - 首页去除 4 张冗余卡片与性能模式四按钮后，顶行自动收紧为全宽电池状态横幅，底行自动舒展为「小米互传 + 妙享桌面」对称双大卡；台式机用户还可将顶部「电池状态卡片」设为隐藏/移除，令双卡自然铺满整个主页，任意部分勾选组合亦自动重算列数与分组间距。
- **10 组后台服务、驱动与残留文件**
  - **B1 逻辑禁用**会按分组停用服务或任务、设置 IFEO `Debugger` 值，或给动态插件加上 `.disabled` 后缀。IFEO 按可执行文件名生效，可能影响其他目录的同名程序。
  - **B2 物理移除**会在预检并备份服务和任务后执行删除。`v1.0.6` 执行前会先通过只读系统预检拦截未收敛 `pending_ops`、WAL 冲突与 `DeleteFlag=1` 待删态，导出 `.reg` 前阻断待删态并经暂存校验原子落盘、拒收含 `DeleteFlag=1` 的毒备份；确认相关服务和任务已删除后，再将同组文件移入保险箱（保留驱动程序存储中的驱动包），同卷还原目录时自动恢复父目录继承 ACL。
- **文件补丁和恢复**在改写前核对内容、生成备份并记录摘要。系统修改另有状态记录，支持按记录重试。清空保险箱会使对应文件失去本地恢复来源。
- **核心互联服务 `micont_service` 体检与修复**
  - `repair-micont` 可单独检查和修复缺失、禁用或停止的服务。该命令可能重建服务或更改其启动、依赖和故障恢复设置。请单独保留原配置，`revert` 不负责撤销这次独立修复。
  - `continuity apply` 调整服务启动顺序与依赖，并创建以 SYSTEM 身份运行的登录守护任务 `\BetterMiPC_ContinuityLogonGuard`。该任务可检查本地互联日志并重启相关服务，详见[隐私说明](SECURITY.md)。可用 `continuity revert` 单独撤销。
- **跨版本升级助手（`6.0.0.39 → 6.0.2.30` 单向迁移与保险箱隔离）**：提供 GUI「4. 升级助手」与 CLI `upgrade check / prepare / archive / config`，支持升级前只读核对与快照保存、完整还原后直接启用新版独立保险箱（`_bettermipc_vault_<版本>`）、覆盖升级后隔离归档旧保险箱（`_bettermipc_upgrades`）、显式二次确认解除已核实的旧 B1 残留、来源未知旧保险箱安全归档脱困；配置导出写无 BOM UTF-8 JSON 且不自动应用，互联自愈默认关闭并在可能覆盖现有登录守护时高亮提示。详见[升级与恢复指南](docs/upgrade-recovery.md)。

---

## 进程、内存与磁盘瘦身实测

> 下表保留早期版本在 Windows x64、管家 `6.0.0.39` 上的进程内存快照和保险箱大小。合计按进程占用相加，共享页可能重复计入。各行描述预期效果，未在 6.0.2.30 上重新测量。移入同盘保险箱通常不会立即释放磁盘空间。

### 瘦身总览

| 维度 | 手动保留 OSD，其余 B2 移除 | 推荐预设，含 OSD 的 B2 移除 | 说明 |
|---|---|---|---|
| **减少常驻后台进程** | **-6 个** | **-7 个** | 另消除 6 类按需拉起组件与 `netfilter2.sys` 内核驱动 |
| **进程工作集合计（Working Set）** | **~96.0 MB** | **~127.0 MB** | 对应私有内存（Private）约 **~51.5 MB ～ ~59.6 MB** |
| **消除运行时峰值开销** | 停用首页 4 卡扫描 + 定时轮询 + 自动更新 | 同左 | 打开主界面不再触发垃圾清理 / 开机加速 / 驱动扫描抖动 |
| **可释放磁盘体积** | **~385 MB**（保留音频/接力时实测 **`346.45 MB`**） | **~388 MB**（含旧版本目录可达 **400 MB+**） | 默认先移入隔离保险箱，确认永久清理后才释放对应空间 |

### 1. 可剔除的冗余后台进程、驱动与内存占用实测

| 对应清理分组 | 进程 / 驱动名 | 实测 Working Set | 实测 Private | 清理后效果 |
|---|---|---:|---:|---|
| 音频流转 / 妙播（3 进程） | `MAFSvr.exe` / `MiPCAudio.exe` / `MiPlayCastService.exe` | 23.28 + 18.22 + 8.64 = **50.14 MB** | **26.97 MB** | B1 禁用或 B2 删除相关服务，减少随系统启动的进程 |
| 应用接力与分布式文件（2 常驻 + 按需） | `handoff_svc.exe` / `DistributedService.exe`（另含按需 `SambaServer.exe` / `distfile.exe`） | 18.48 + 14.14 = **32.62 MB** | **21.48 MB** | 卸载 `handoff_service` / `dist_service` 并移除 SMB 服务端 |
| 桌面按键 OSD（1 进程） | `OSDUtility.exe`（及启动器 `OSDLauncher.exe`） | **30.96 MB** | **8.11 MB** | 默认 B2 移除，同时移除工具页的 OSD 设置 |
| 辅助插件宿主与扫描引擎（1 进程） | `XiaomiPcHost.exe`（挂载 `PluginJunkCleaner` / `CleanerEngine` / `PluginSystemBoost` / `PluginNetProtect`） | **13.27 MB**（空壳态） | **3.07 MB**（空壳态） | 删除 `\XiaomiPCHostTask` 并 IFEO 拦截，减少后台扫描 |
| 网络防护内核驱动 | `netfilter2.sys`（`netfilter2` 服务） | 内核态非分页池 | — | B2 卸载并重启后退出内核网络过滤栈 |
| 按需触发与驻留组件 | `XaAppStore.exe`、`PcyybAssistant.exe`、`AndrowsInstaller.exe`、`MiDistributedCameraBroker*.exe`、`mistreamservice.exe`、`FixServiceTool.exe` | 按需拉起 | — | B2 将分组文件移入保险箱，减少按需启动 |
| **常驻冗余合计（7 进程）** | — | **126.99 MB** | **59.63 MB** | 扣除 OSD 后合计 **96.03 MB WS / 51.52 MB Priv** |

### 2. 硬编码保留的核心互联进程基线（7 个）

下表记录了保留核心互联功能时的进程占用。具体保护范围见源码 `src/config.rs` 中的服务名和相对路径。

| 核心进程 | 职责 | 实测 Working Set | 实测 Private |
|---|---|---:|---:|
| `XiaomiPCManager.exe` | 主界面与控制中心 WPF 宿主（主窗口打开态） | 186.36 MB | 93.19 MB |
| `XiaomiClipboard.exe` | 跨端剪贴板同步引擎 | 158.41 MB | 78.70 MB |
| `MiSmartShareHost.exe` | 跨端互联主宿主（妙享桌面 / 小米互传） | 77.90 MB | 76.97 MB |
| `MiService.exe` | 小米基础系统服务 | 55.88 MB | 46.55 MB |
| `micont_service.exe` | Lyra 局域网发现与互联引擎 | 52.52 MB | 19.88 MB |
| `XiaomiHost.exe` | 管家核心宿主 | 46.55 MB | 24.72 MB |
| `XiaomiService.exe` | 管家主系统服务 | 10.86 MB | 2.04 MB |
| **核心 7 进程合计（主窗口打开态）** | — | **~588.5 MB** | **~342.1 MB** |

> **内存与生效说明**
> 1. 主界面采用 WebView2 渲染，打开主窗口时会额外派生若干 `msedgewebview2.exe` 子进程。**关闭主窗口退居托盘后**，可再次查看任务管理器，核实 WebView2 进程的占用。
> 2. 界面精简（A1/A2/A3）后，请**重启小米电脑管家**检查效果。B2 卸载的 Windows 服务、`netfilter2.sys` 内核驱动及已启动的 `XiaomiPcHost.exe` 等常驻进程可能需要**重启系统**后复查。
> 3. 磁盘瘦身明细（实测 `6.0.0.39`）：`MiService2_Setup.exe`（`271.36 MB`）、`windowsdesktop-runtime-8.0.29-win-x64.exe`（`58.70 MB`）、`MiSmartShare\handoff`（`~16.2 MB`）、`SambaServer.exe`（`15.46 MB`）、`mistreamservice.exe`（`10.14 MB`）、`AndrowsInstaller.exe`（`6.89 MB`）、音频流转组件（`~6.4 MB`）、应用宝及插件/驱动集合（`~13 MB`）等。

---

## 工作原理

```mermaid
flowchart LR
    U["GUI / CLI 配置"] --> B["核对 .orig.bak 基线及文件摘要"]
    B --> A1["A1: index.html 外挂 CSS/JS 自适应重排"]
    B --> A2["A2: main.js 唯一特征源码剔除"]
    B --> A3["A3: XiaomiPCManager.dll BAML 折叠 + 568→468 + .bmipc IL 桩"]
    U --> S["B1 逻辑禁用 / B2 物理移除"]
    S --> W{"核心互联白名单校验"}
    W -- "放行非核心项" --> V["隔离保险箱 source_version + .reg/.xml 备份"]
    W -- "核心三件套与静态 DLL" --> P["跳过 B1/B2 清理"]
    U --> C["repair-micont / 双层互联自愈"]
    C --> C1["一层: delayed-auto 依序启动（禁连 DISABLED MiService）"]
    C --> C2["二层: \\BetterMiPC_ContinuityLogonGuard 仅扫当前 PID"]
```

---

## 快速开始

### 前置条件

- Windows 10 / Windows 11 (x64)
- 系统操作只支持在 Windows 登记的 **小米电脑管家 `6.0.0.39` 和 `6.0.2.30`**，并校验管家主程序的版本和小米发布者签名。重建互联服务前还会校验服务程序。安装登记或验签失败时请先核对安装来源。
- Release 构建包含管理员权限清单。请只在可信目录内使用可信的安装文件、配置、备份和状态记录。

### 图形界面

1. 解压 Windows 完整包后启动 `BetterMiPC_GUI.exe`，或直接运行单独下载的 `BetterMiPC_GUI_v1.0.6.exe`，核对目标版本和操作模式。未通过安装核验的目录按离线模式处理，禁用系统修复入口。
2. 先查看已加载的配置。推荐预设移除 12 处通用界面项，保留首页电池卡，后台分组使用 B2，并启用双层局域网互联修复。**推荐移除和保守隐藏均默认 B2 移除 OSD**。如需键盘状态提示，请在后台服务页将 OSD 改为「保留」。已有配置按保存的选择加载。
3. 应用后查看执行日志。关闭主窗口时管家可能仍在运行。请从托盘完整退出后再启动管家，或重启 Windows 以加载新文件。若配置包含 B2 服务移除且检测到目标目录驻留进程，界面会展示操作内确认条（支持取消后先从托盘退出、直接继续或确认结束驻留进程）。出现待删、待重启或冲突提示时，按下方说明核实。

### 命令行

以下 PowerShell 示例按用途单独运行，假定当前目录为完整包解压目录或自行编译的 `target\release` 目录。先查看状态，再决定是否修改。应用新配置前会尝试恢复上次的设置，因此改为「保留」也可能触发还原操作。

```powershell
.\BetterMiPC_CLI.exe status

# 应用推荐预设并在用户显式授权后结束目标目录驻留进程再卸载 B2 服务
.\BetterMiPC_CLI.exe apply --preset recommended --kill-resident

# 只隐藏通用界面项，保留后台分组，关闭互联修复
.\BetterMiPC_CLI.exe apply --preset hide --services keep --osd keep --lan-continuity-fix false

# 导出推荐预设，检查 JSON 后再应用
.\BetterMiPC_CLI.exe export-config --preset recommended my_profile.json
.\BetterMiPC_CLI.exe apply --config my_profile.json

# 独立管理登录守护和协同服务配置
.\BetterMiPC_CLI.exe continuity apply
.\BetterMiPC_CLI.exe continuity revert

# 仅在核实服务异常后考虑单独修复
.\BetterMiPC_CLI.exe repair-micont

# 按本机现有记录恢复；若历史升级/删除曾留下含 DeleteFlag=1 的异常 .reg 备份，可运行脱困命令
.\BetterMiPC_CLI.exe revert
.\BetterMiPC_CLI.exe recover-service-backup --mode drop
.\BetterMiPC_CLI.exe recover-service-backup --mode rebuild

# 6.0.0.39 → 6.0.2.30 升级助手（只读检查、保存快照、覆盖后归档与导出选择，详见 docs/upgrade-recovery.md）
.\BetterMiPC_CLI.exe upgrade check
.\BetterMiPC_CLI.exe upgrade prepare --confirm <检查输出确认码>
.\BetterMiPC_CLI.exe upgrade archive --confirm <检查输出确认码>
```

**离线副本**请放在单独的父目录中。程序会拒绝对与已登记安装共享产品根目录的副本执行离线修改。显式传入 `--dir` 指向副本的版本目录，并加 `--files-only`。它跳过 Windows 服务、任务及注册表修改，但仍会按预设修改副本中的插件和文件，并在父目录保存保险箱。

```powershell
$copy = 'D:\MiPC-test\6.0.0.39'
.\BetterMiPC_CLI.exe apply --dir $copy --files-only --preset recommended
.\BetterMiPC_CLI.exe revert --dir $copy --files-only
```

**旧版目录清理**默认关闭，GUI 不提供此选项。指定版本目录或离线操作不会扫描同级旧版。只有 CLI 的 `apply` 显式选择产品根目录、添加 `--cleanup-old-versions` 且 `disk_cleanup` 为 B2 时，才会将通过产品、版本和签名核验的较旧目录移入保险箱。下面的应用命令还会执行推荐预设的其他修改。

```powershell
$root = 'C:\Program Files\MI\XiaomiPCManager'
.\BetterMiPC_CLI.exe status --dir $root
.\BetterMiPC_CLI.exe apply --dir $root --preset recommended --cleanup-old-versions
```

## 操作与恢复

- **重装后发现旧登录守护。** 启用双层自愈时，工具会核对 v1.0.3 的原始任务定义，匹配后先备份再升级。请勿手动删除同名任务。若上次界面和后台精简已完成、仅互联自愈失败，保留保险箱，在「2. 后台服务与互联」点击「启用双层自愈」，或运行 `BetterMiPC_CLI.exe continuity apply`。该操作不会重做精简。若已选择还原且提示服务待重启，请先重启 Windows 并再次还原核对。
- **先保存工作。** 系统模式默认只向目标安装内相关程序的窗口发送正常关闭请求。`--no-kill` 可跳过窗口关闭请求，B1/B2 仍可能停用或删除服务。若执行 B2 永久移除 Windows 服务时仍有管家托盘或互联宿主驻留，建议先从托盘彻底退出再操作（或在确认后使用 GUI「结束后台进程并继续」/ CLI `apply --kill-resident`），降低触发 `DeleteFlag=1` 待删锁定的概率。
- **保留备份和清单。** A1、A2、A3 会先在内存中计算补丁，再分步提交。版本目录内的 `.bettermipc-patches.json` 记录原件和输出的长度、SHA-256。对于只有 `.orig.bak` 的旧版备份，若现用文件与备份不同，需要根据配置重放补丁并逐字节核对。不能确认归属时请保留两份文件和旧配置，不要删除状态文件绕过拦截。
- **确认保险箱的来源。** 默认使用版本目录旁的 `_bettermipc_vault`，该目录不存在时会沿用已有的 `_mipcm_slimmer_vault`。经升级助手确认切换后，新版使用版本独立目录 `_bettermipc_vault_<版本>`（如 `_bettermipc_vault_6.0.2.30`），旧保险箱原地保留、快照存入 `_bettermipc_upgrades`。请使用 `v1.0.5` 及以上版本操作独立保险箱，切勿用清空操作处理跨版本冲突。详见[升级与恢复指南](docs/upgrade-recovery.md)。
- **区分部分成功与完成。** 文件、系统服务、计划任务和互联修复分别记录进度，整次操作不会自动一起回滚。遇到文件占用请解除占用后重试。服务待删或导入后待重启时，请保留记录，重启 Windows 后重新查看状态。如正在还原，请再次运行 `revert` 核实并继续处理。若外部程序已更改配置或任务定义，应先核实冲突，避免覆盖新设置。
- **毒 `.reg` 与孤儿待删键脱困。** `v1.0.6` 在改写文件前执行只读系统预检，且 `revert` 在 Step 0 对账失败时立即中止（Fail-Fast），避免移回保险箱引发裂脑状态。若历史操作遗留含 `DeleteFlag=1` 的毒 `.reg` 或孤儿待删键，可运行 `BetterMiPC_CLI.exe recover-service-backup --mode drop`（将毒 `.reg` 隔离改名为 `.poisoned.bak`、清理孤儿键与滞留状态并重置同组已存在目录继承权限）或 `--mode rebuild`（校验小米发布者签名后重建白名单 Win32 服务；内核驱动 `netfilter2` 显式拒绝自动重建并引导官方安装包修复）。
- **永久清理无法撤销。** `purge-vault` 默认只列出来源版本、保险箱路径和待清理项。确认已另存必要文件后，才考虑运行 `purge-vault --confirm`，复核列表并按提示输入 `PURGE`。程序在锁内复核并逐项记录结果。中断时已删除的项目无法用 `revert` 找回，保留状态并重新预览剩余项目。

---

## 可定制项清单

### 1. 13 处界面元素（每项支持 `保留` / `隐藏` / `移除`）

| 区域 | 界面项 | CLI 参数 | 说明 |
|---|---|---|---|
| **主界面顶栏** | 右上角「应用商店」按钮 | `--top-app-store` | 移除时同步停用启动查询 `useEffect` |
| **主界面顶栏** | 右上角「换机助手」按钮 | `--top-migrate` | 自动处理孤立分割线与空容器 |
| **主界面侧栏** | 左侧底部「反馈」导航 | `--nav-feedback` | 同步清除「互联」下方分割线，保留 0/1/2 索引 |
| **首页顶行** | 「换机助手」轮播卡片 | `--home-banner` | 移除时停用 5s 轮播定时器与激活时间查询 |
| **首页顶行** | 「垃圾清理」扫描卡片 | `--home-cleaner` | 移除时由 A3 同步阻断启动清理扫描与低空间提醒 |
| **首页底行** | 「开机加速」卡片 | `--home-boot-boost` | 移除时停用开机加速扫描与后端订阅 |
| **首页底行** | 「驱动管理」卡片 | `--home-driver` | 移除时消除“从服务器获取信息失败”与后端订阅 |
| **首页电池卡** | 性能模式四按钮区 | `--home-perf-mode` | 保留电量与渐变进度条，自动收紧为顶部横幅 |
| **首页电池卡** | 顶部「电池状态 / 电量进度」整张卡片（**台式机适合移除**） | `--home-battery` | 默认保留；台式机常显示 255% 电量，隐藏/移除后底行双卡铺满全页 |
| **控制中心浮窗** | 「电池性能模式」卡片 | `--cc-perf-mode` | BAML `Collapsed` + 窗口高度 `568px → 468px`；移除加注 IL 桩 |
| **工具页导航** | 「屏幕与显示」入口 | `--tool-display` | 自动折叠空分组容器，无多余空白间距 |
| **工具页导航** | 「电脑清理」入口 | `--tool-cleaner` | 与开机加速同组，全关时消除整组空行 |
| **工具页导航** | 「开机加速」入口 | `--tool-boot-boost` | 若上次停留该页，自动切换至首个可用入口 |

### 2. 10 组后台服务、插件与残留（每组支持 `保留` / `B1 逻辑禁用` / `B2 物理移除`）

| 分组 | 涉及服务 / 驱动 / 计划任务 / 组件 | 推荐预设默认 |
|---|---|---|
| 垃圾清理与开机加速插件 | `Plugins\PluginJunkCleaner.dll` / `CleanerEngine.dll` / `PluginSystemBoost.dll` / `bootacc.*` | B2 移除 |
| 网络防护内核驱动 | `netfilter2` 服务与 `netfilter2.sys` 驱动 + `PluginNetProtect.dll` | B2 移除 |
| 应用商店 / 应用宝 / 换机助手 | `XaAppStore.exe` / `AppShorePlugs.dll` / `AppStore*Plugs.dll` / `PcyybAssistant.exe` / `AndrowsInstaller.exe` / `MiMigrateCSharp.dll` | B2 移除 |
| 辅助修复插件与计划任务 | `\XiaomiPCHostTask` + `XiaomiPcHost.exe` + `PluginAppRepair` / `AppRecovery` / `CheckExplorer` / `ECLog` | B2 移除 |
| 音频流转 / 妙播服务 | `MiPlayCastService` / `MAFSvr` / `MiPCAudio.exe` + 音频驱动（保留静态导入 DLL） | B2 移除 |
| 跨设备虚拟相机与串流 | `MiDistributedCameraBroker*.exe` / `mistreamservice.exe` + 虚拟相机驱动 | B2 移除 |
| 应用接力与分布式文件/SMB | `handoff_service` (`handoff_svc.exe` + `MiSmartShare\handoff`) / `dist_service` / `DistributedService` / `SambaServer.exe`（保留核心 SDK DLL） | B2 移除 |
| 桌面按键 OSD 提示 | `OSDLauncher.exe` / `OSDUtility.exe`、工具页 OSD 设置及专用请求处理 | **B2 移除** |
| 防复活与去自动更新 | A3 IL 阻断自动检查更新 + 拦截/移除 `FixServiceTool.exe` | B2 移除 |
| 大体积安装包 | `MiService2_Setup.exe` (271 MB)、`windowsdesktop-runtime-8.0.29-win-x64.exe` (59 MB) | B2 清理，旧版目录另需显式选择 |

OSD 独立于 `--services`。选择 `--osd b2` 时，两个程序移入保险箱，A2 移除「工具 → OSD 设置」、页面组件和 CapsLock / NumLock 的读写与订阅，A3 停用 OSD 专用请求处理。选择 `--osd b1` 或 `--osd keep` 会保留设置页及其逻辑。快捷键指南与控制中心共用的服务状态不受该选项影响。

### 3. B1/B2 清理排除项

- **核心服务**：`MiService`、`micont_service`、`XiaomiService`、`MiDeviceService`
- **核心进程与互联三件套**：`XiaomiPCManager.exe/.dll`、`XiaomiHost.exe`、`XiaomiClipboard.exe/.dll`、`MiSmartShareHost.exe`、`MiSmartShareDevice.exe`、`MiScreenShare.exe`、`MiDropTransfer.dll`、`MiDropShellExt.dll`、`micont_service.exe`、`micont_rtm.dll`、`MiSmartShareDLL.dll`、`MiSmartShareClrWrapper.dll`、`MiSSO.dll`
- **`MiSmartShareDLL.dll` 静态导入 DLL**：`OneTrackDll.dll`、`MiEventTrack.dll`、`Update.dll`、`MiPlayPCAudioDll.dll`、`MiDistributedCamera.dll`、`MiDistributedFileServer.dll`、`MiDistributedAudio.dll`、`dist_handoff_sys_sdk.dll`、`dist_data_sdk.dll`、`dist_hw_srv_sdk.dll`、`lyra_dist_srv_sdk.dll`

---

## 从源码构建与验证

使用 Rust `1.100.0`（Edition 2024）与 MSVC 工具链。默认测试显式跳过需要本机安装或真实样本的用例。仅在具备相应安装及基线文件的受控环境中运行 `--include-ignored`，详见[贡献指南](CONTRIBUTING.md)。

```powershell
# 静态代码检查（零告警门禁）
cargo clippy --locked --all-targets -- -D warnings

# 运行常规测试
cargo test --locked --all-targets

# 单独验证真实副本前，按贡献指南准备两个版本的基线与 Node.js
$env:BETTERMIPC_SAMPLE_60230 = 'D:\MiPC-test\6.0.2.30'
cargo test --locked --all-targets -- --include-ignored
node --test tests/header_actions.cjs

# 编译 Release 优化产物（自动嵌入 UAC 清单；rustc 逆序匹配 --remap-path-prefix，宽前缀须放前面、精确路径放后面）
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=/build --remap-path-prefix=$PWD=/src --remap-path-prefix=$env:USERPROFILE\.cargo\registry\src=/cargo/registry -C link-arg=/PDBALTPATH:%_PDB%"
cargo build --release --locked
```

产物位于 `target\release\BetterMiPC_GUI.exe` 与 `target\release\BetterMiPC_CLI.exe`。若构建路径含空格或自定义了 `CARGO_TARGET_DIR`，请改用 `CARGO_ENCODED_RUSTFLAGS`（详见 `.github/workflows/release.yml`）。调试时可设置环境变量 `BETTERMIPC_SKIP_MANIFEST=1` 跳过清单嵌入，或设置 `BETTERMIPC_NO_ELEVATE=1` 跳过运行时自提权。

---

## 文档导航、协议与免责声明

- **开源协议**：本项目源代码依据 [GNU General Public License v3.0 or later (LICENSE)](LICENSE) 开源；按 GPL 分发含 Slint 的组合 GUI 产物时整体受 GPL-3.0-only 约束，详见 [DISCLAIMER.md](DISCLAIMER.md)。
- **免责声明**：使用或分发前请务必完整阅读 [DISCLAIMER.md](DISCLAIMER.md)。
- **安全与隐私**：详见 [SECURITY.md](SECURITY.md)。
- **版本记录与贡献**：详见 [CHANGELOG.md](CHANGELOG.md) 与 [CONTRIBUTING.md](CONTRIBUTING.md)。
- **新版适配与升级指南**：详见 [6.0.2.30 适配记录](docs/compatibility-6.0.2.30.md) 与 [升级与恢复指南](docs/upgrade-recovery.md)。
