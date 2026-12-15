# BetterMiPC

面向 **小米电脑管家 `6.0.0.39`**（Windows x64）的独立开源界面精简美化与后台服务清理工具，使用纯 Rust 编写，提供原生图形界面（Slint）与命令行（CLI）双端入口。

![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?style=flat-square)
![Target](https://img.shields.io/badge/Target-XiaomiPCManager%206.0.0.39-FF6900?style=flat-square)
![Rust](https://img.shields.io/badge/Rust-Edition%202024-DEA584?style=flat-square)
![License](https://img.shields.io/badge/License-GPL--3.0--or--later-2EA043?style=flat-square)

> **适用边界**：本项目面向已安装官方 **小米电脑管家 `6.0.0.39`** 的 Windows 用户，用于按需精简冗余界面卡片、收紧控制中心浮窗高度，以及禁用或卸载不需要的后台服务/插件/驱动，同时通过硬编码白名单全程保护 **妙享桌面 / 小米互传 / 跨端剪贴板** 正常可用。使用前请阅读 [DISCLAIMER.md](DISCLAIMER.md)。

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
  - **隐藏模式**：前端采用 A1 外挂 CSS/JS 隐藏并自适应重排；控制中心采用 A3 BAML 原生 `Visibility="Collapsed"` + 窗口高度 `568px → 468px` 收紧，零黑底空洞。
  - **移除模式**：前端额外采用 A2 从 `dist/static/js/main.js` 源码级剔除路由、组件与后台轮询定时器；控制中心与后端扫描额外采用 A3 纯 Rust ECMA-335 IL 重定位补丁停用初始化。
- **自适应自然排版（支持深色 / 浅色双主题）**
  - 首页去除 4 张冗余卡片与性能模式四按钮后，顶行自动收紧为全宽电池状态横幅，底行自动舒展为「小米互传 + 妙享桌面」对称双大卡；台式机用户还可将顶部「电池状态卡片」设为隐藏/移除，令双卡自然铺满整个主页，任意部分勾选组合亦自动重算列数与分组间距。
- **10 组后台服务、驱动与残留双模式治理（`B1 逻辑禁用` / `B2 物理永久移除`）**
  - **B1 逻辑禁用**：停止并禁用服务/计划任务、IFEO 静默拦截冗余进程、将动态插件改名 `.disabled`，不删文件。
  - **B2 物理永久移除**：先完成全组查询与 `.reg`（服务）/ 标准 UTF-16LE `.xml`（计划任务）备份验证后再执行 `sc delete` / `schtasks /Delete`，确认服务与任务实际删除后再将同组冗余组件与大体积安装包移入隔离保险箱（为保证 100% 可回滚，暂跳过不可逆 `pnputil` 驱动存储卸载），并通过 A3 IL 补丁阻断自动更新防覆盖。
- **核心互联硬编码保护白名单 + 一键无损还原**
  - 严格锁定 **妙享桌面 / 小米互传 / 跨端剪贴板** 及其全部核心服务与 `MiSmartShareDLL.dll` 静态导入 DLL，拒绝任何破坏性误删。
  - 所有改写均基于首次不可变 `.orig.bak` 基线（A2 附带归属校验）与同级 `_bettermipc_vault` 隔离保险箱（记录 `source_version` 跨版本隔离、暂存全字节校验与同名内容冲突不覆盖、GUI 清空保险箱二次确认锁目标），支持随时在 `保留 ↔ 隐藏 ↔ 移除` 及 `B1 ↔ B2` 间反复切换（含未重启连续切换 B2/B1 时的注册表 `RegistryOnly` 态精确清理），并可一键还原出厂状态。
  - **零联网、零遥测、完全离线本地运行**：独立按目标设计并演进，不依赖其他外部补丁项目。
- **核心互联服务 `micont_service` 体检修复 + 双层局域网互联自愈（v1.0.2 ~ v1.0.3）**
  - **缺失/待删一键重建（`repair-micont`）**：自动检测官方安装 60 秒超时自删导致的 `micont_service` 缺失（`1060`）、`DeleteFlag=1` 待删锁定及禁用/停止状态，可基于受保护的当前版本 `MiSmartShare\micont_service.exe` 重建或优化服务并配置 5 秒异常自动重启策略。
  - **双层局域网互联自愈（`continuity apply|revert`）**：① 服务启动排序层：将 `micont_service` 及本机**未禁用**的关联协同服务（`dist_service`、`DistributedService`、`handoff_service`）设为 `delayed-auto` 并补齐依赖链，同时**严格禁止**将已被禁用的 `MiService` 纳入强依赖，并通过 `v2` 修改归属校验确保绝不复活 B1/B2 或外部工具已禁用的服务；② 登录自愈守护层：注册登录触发计划任务 `\BetterMiPC_ContinuityLogonGuard`（15 秒延迟、`S-1-5-18` 内嵌 UTF-16LE 脚本、`Global\` 互斥锁），仅按当前进程 PID 与 `StartTime` 只读排查锁屏停留导致的 `account_id=0000` / 超时卡死并复核重启。

---

## 进程、内存与磁盘瘦身实测

> 以下数据均采集自 **Windows x64 + 小米电脑管家 `6.0.0.39`** 真机运行态（PowerShell `Get-Process` 实测 `WorkingSet` / `PrivateMemorySize`，以及隔离保险箱目录实际体积统计），仅列出可核验的真实测量值。

### 瘦身总览

| 维度 | 推荐预设（保留 OSD，其余 B2 移除） | 全量 B2 移除（含 OSD） | 说明 |
|---|---|---|---|
| **减少常驻后台进程** | **-6 个** | **-7 个** | 另消除 6 类按需拉起组件与 `netfilter2.sys` 内核驱动 |
| **直接释放常驻内存（Working Set）** | **~96.0 MB** | **~127.0 MB** | 对应私有工作集（Private）释放 **~51.5 MB ～ ~59.6 MB** |
| **消除运行时峰值开销** | 停用首页 4 卡扫描 + 定时轮询 + 自动更新 | 同左 | 打开主界面不再触发垃圾清理 / 开机加速 / 驱动扫描抖动 |
| **可释放磁盘体积** | **~385 MB**（保留音频/接力时实测 **`346.45 MB`**） | **~388 MB**（含旧版本目录可达 **400 MB+**） | 默认先移入隔离保险箱，执行 `purge-vault` 后释放物理空间 |

### 1. 可剔除的冗余后台进程、驱动与内存占用实测

| 对应清理分组 | 进程 / 驱动名 | 实测 Working Set | 实测 Private | 清理后效果 |
|---|---|---:|---:|---|
| 音频流转 / 妙播（3 进程） | `MAFSvr.exe` / `MiPCAudio.exe` / `MiPlayCastService.exe` | 23.28 + 18.22 + 8.64 = **50.14 MB** | **26.97 MB** | B1 禁用或 B2 永久卸载服务，不再随系统常驻 |
| 应用接力与分布式文件（2 常驻 + 按需） | `handoff_svc.exe` / `DistributedService.exe`（另含按需 `SambaServer.exe` / `distfile.exe`） | 18.48 + 14.14 = **32.62 MB** | **21.48 MB** | 卸载 `handoff_service` / `dist_service` 并移除 SMB 服务端 |
| 桌面按键 OSD（1 进程，推荐预设保留） | `OSDUtility.exe`（及启动器 `OSDLauncher.exe`） | **30.96 MB** | **8.11 MB** | 若无需桌面快捷键提示，可选 B1/B2 移除 |
| 辅助插件宿主与扫描引擎（1 进程） | `XiaomiPcHost.exe`（挂载 `PluginJunkCleaner` / `CleanerEngine` / `PluginSystemBoost` / `PluginNetProtect`） | **13.27 MB**（空壳态） | **3.07 MB**（空壳态） | 删除 `\XiaomiPCHostTask` 并 IFEO 拦截，重启后彻底消失且不再产生扫描峰值 |
| 网络防护内核驱动 | `netfilter2.sys`（`netfilter2` 服务） | 内核态非分页池 | — | B2 卸载并重启后退出内核网络过滤栈 |
| 按需触发与驻留组件 | `XaAppStore.exe`、`PcyybAssistant.exe`、`AndrowsInstaller.exe`、`MiDistributedCameraBroker*.exe`、`mistreamservice.exe`、`FixServiceTool.exe` | 按需拉起 | — | B2 物理移出隔离区，杜绝后台静默拉起、修复复活与更新回滚 |
| **常驻冗余合计（7 进程）** | — | **126.99 MB** | **59.63 MB** | 推荐预设（保留 OSD）直接释放 **96.03 MB WS / 51.52 MB Priv** |

### 2. 硬编码保留的核心互联进程基线（7 个）

为了确保 **妙享桌面 / 小米互传 / 跨端剪贴板** 与主界面稳定工作，以下 7 个核心进程被纳入硬编码白名单，程序**绝不禁用或删除**：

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

> **内存与生效说明**：
> 1. 主界面采用 WebView2 渲染，打开主窗口时会额外派生若干 `msedgewebview2.exe` 子进程；**关闭主窗口退居托盘后**，WebView2 页面渲染内存会自动释放，仅保留上述后台常驻进程。
> 2. 界面精简（A1/A2/A3）在**重启小米电脑管家**后立即生效；B2 卸载的 Windows 服务、`netfilter2.sys` 内核驱动及已启动的 `XiaomiPcHost.exe` 等常驻进程在**重启系统后**完全退出。
> 3. 磁盘瘦身明细（实测 `6.0.0.39`）：`MiService2_Setup.exe`（`271.36 MB`）、`windowsdesktop-runtime-8.0.29-win-x64.exe`（`58.70 MB`）、`MiSmartShare\handoff`（`~16.2 MB`）、`SambaServer.exe`（`15.46 MB`）、`mistreamservice.exe`（`10.14 MB`）、`AndrowsInstaller.exe`（`6.89 MB`）、音频流转组件（`~6.4 MB`）、应用宝及插件/驱动集合（`~13 MB`）等。

---

## 工作原理

```mermaid
flowchart LR
    U["GUI / CLI 配置"] --> B["不可变 .orig.bak 基线"]
    B --> A1["A1: index.html 外挂 CSS/JS 自适应重排"]
    B --> A2["A2: main.js 唯一特征源码剔除"]
    B --> A3["A3: XiaomiPCManager.dll BAML 折叠 + 568→468 + .bmipc IL 桩"]
    U --> S["B1 逻辑禁用 / B2 物理移除"]
    S --> W{"核心互联白名单校验"}
    W -- "放行非核心项" --> V["隔离保险箱 source_version + .reg/.xml 备份"]
    W -- "核心三件套与静态 DLL" --> P["锁定保护，拒绝触碰"]
    U --> C["repair-micont / 双层互联自愈"]
    C --> C1["一层: delayed-auto 依序启动（禁连 DISABLED MiService）"]
    C --> C2["二层: \\BetterMiPC_ContinuityLogonGuard 仅扫当前 PID"]
```

---

## 快速开始

### 前置条件

- Windows 10 / Windows 11 (x64)
- 已安装小米电脑管家 **`6.0.0.39`**（默认探测 `C:\Program Files\MI\XiaomiPCManager`）
- 管理员权限（修改 `Program Files`、系统服务与计划任务必需；Release 产物已内嵌 UAC 提权清单）

### 方式一：图形界面（推荐）

1. 从 `dist/` 或 Releases 页面获取 `BetterMiPC_GUI_v1.0.3.exe`。
2. 双击运行并在 UAC 弹窗中点击**「是」**。
3. 程序默认加载**「推荐：全面移除」**预设（12 处通用界面项移除 + 冗余服务 B2 移除 + 双层局域网互联修复；默认保留首页电池卡、OSD 与核心互联三件套；台式机可在「1. 界面精简 (13 项)」中将「首页顶部电池状态卡片」设为移除，或在「2. 后台服务与互联」页微调）。
4. 点击右下角**「立即应用修改」**，完成后重新启动小米电脑管家即可生效。

### 方式二：命令行（CLI）

在管理员终端中运行 `BetterMiPC_CLI_v1.0.3.exe`：

```powershell
# 查看当前安装目录、各层补丁状态、micont_service 体检及双层互联自愈状态
.\BetterMiPC_CLI_v1.0.3.exe status

# 一键应用推荐全移除方案 (A1 + A2 + A3 + B2 + 双层局域网互联修复)
.\BetterMiPC_CLI_v1.0.3.exe apply --preset recommended

# 仅独立应用或撤销双层局域网互联自愈修复（delayed-auto 依赖链 + 登录守护任务）
.\BetterMiPC_CLI_v1.0.3.exe continuity apply
.\BetterMiPC_CLI_v1.0.3.exe continuity revert

# 一键应用保守方案 (全部隐藏 + B1 逻辑禁用 + 双层互联修复，不改 main.js、不删文件)
.\BetterMiPC_CLI_v1.0.3.exe apply --preset hide

# 混合精细定制示例（逐项覆盖隐藏或移除；台式机可追加 --home-battery remove）
.\BetterMiPC_CLI_v1.0.3.exe apply --preset recommended `
  --home-battery remove `
  --home-perf-mode hide `
  --cc-perf-mode hide `
  --tool-display keep `
  --services b1 `
  --lan-continuity-fix false

# 导出 / 加载 JSON 配置文件
.\BetterMiPC_CLI_v1.0.3.exe export-config --preset recommended my_profile.json
.\BetterMiPC_CLI_v1.0.3.exe apply --config my_profile.json

# 检测并一键修复/优化缺失或待删的核心互联服务 micont_service
.\BetterMiPC_CLI_v1.0.3.exe repair-micont

# 一键完整还原所有界面、DLL、服务、计划任务、互联修复与保险箱文件
.\BetterMiPC_CLI_v1.0.3.exe revert

# 确认稳定后，永久清空隔离保险箱释放磁盘空间（不可逆）
.\BetterMiPC_CLI_v1.0.3.exe purge-vault
```

> 离线目录沙盒测试可附加 `--dir <副本路径> --files-only --no-kill`，仅对指定副本执行文件级补丁，不触碰真实系统服务。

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
| 应用商店 / 应用宝 / 换机助手 | `XaAppStore.exe` / `AppStore*Plugs.dll` / `PcyybAssistant.exe` / `AndrowsInstaller.exe` / `MiMigrateCSharp.dll` | B2 移除 |
| 辅助修复插件与计划任务 | `\XiaomiPCHostTask` + `XiaomiPcHost.exe` + `PluginAppRepair` / `AppRecovery` / `CheckExplorer` / `ECLog` | B2 移除 |
| 音频流转 / 妙播服务 | `MiPlayCastService` / `MAFSvr` / `MiPCAudio.exe` + 音频驱动（保留静态导入 DLL） | B2 移除 |
| 跨设备虚拟相机与串流 | `MiDistributedCameraBroker*.exe` / `mistreamservice.exe` + 虚拟相机驱动 | B2 移除 |
| 应用接力与分布式文件/SMB | `handoff_service` (`handoff_svc.exe` + `MiSmartShare\handoff`) / `dist_service` / `DistributedService` / `SambaServer.exe`（保留核心 SDK DLL） | B2 移除 |
| 桌面按键 OSD 提示 | `OSDLauncher.exe` / `OSDUtility.exe` | **保留** |
| 防复活与去自动更新 | A3 IL 阻断自动检查更新 + 拦截/移除 `FixServiceTool.exe` | B2 移除 |
| 大体积安装包与旧版残留 | `MiService2_Setup.exe` (271 MB)、`windowsdesktop-runtime-*.exe` (59 MB) 及旧版本目录 | B2 清理 |

### 3. 硬编码核心保护白名单（永不禁用、永不移除）

- **核心服务**：`MiService`、`micont_service`、`XiaomiService`、`MiDeviceService`
- **核心进程与互联三件套**：`XiaomiPCManager.exe/.dll`、`XiaomiHost.exe`、`XiaomiClipboard.exe/.dll`、`MiSmartShareHost.exe`、`MiSmartShareDevice.exe`、`MiScreenShare.exe`、`MiDropTransfer.dll`、`MiDropShellExt.dll`、`micont_rtm.dll`、`MiSmartShareDLL.dll`、`MiSSO.dll`
- **`MiSmartShareDLL.dll` 静态导入 DLL**：`OneTrackDll.dll`、`MiEventTrack.dll`、`Update.dll`、`MiPlayPCAudioDll.dll`、`MiDistributedCamera.dll`、`MiDistributedFileServer.dll`、`MiDistributedAudio.dll`、`dist_*_sdk.dll`、`lyra_dist_srv_sdk.dll`

---

## 从源码构建与验证

需要 Rust `1.88+`（Edition 2024，本项目使用 Rust 1.100 与锁定 `Cargo.lock` 验证通过）及 MSVC 工具链：

```powershell
# 静态代码检查（零告警门禁）
cargo clippy --locked --all-targets -- -D warnings

# 运行自动化测试（含服务备份/还原/互联状态机与真实 6.0.0.39 沙盒端到端验证）
cargo test --locked

# 编译 Release 优化产物（自动嵌入 UAC 清单；rustc 逆序匹配 --remap-path-prefix，宽前缀须放前面、精确路径放后面）
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=/build --remap-path-prefix=$PWD=/src --remap-path-prefix=$env:USERPROFILE\.cargo\registry\src=/cargo/registry -C link-arg=/PDBALTPATH:%_PDB%"
cargo build --release --locked
```

产物位于 `target\release\BetterMiPC_GUI.exe` 与 `target\release\BetterMiPC_CLI.exe`。调试时可设置环境变量 `BETTERMIPC_SKIP_MANIFEST=1` 跳过清单嵌入，或设置 `BETTERMIPC_NO_ELEVATE=1` 跳过运行时自提权。

---

## 文档导航、协议与免责声明

- **开源协议**：本项目依据 [GNU General Public License v3.0 or later (LICENSE)](LICENSE) 开源（与所依赖的 Slint 开源版协议保持完全合规）。
- **免责声明**：使用或分发前请务必完整阅读 [DISCLAIMER.md](DISCLAIMER.md)。
- **安全与隐私**：详见 [SECURITY.md](SECURITY.md)。
- **版本记录与贡献**：详见 [CHANGELOG.md](CHANGELOG.md) 与 [CONTRIBUTING.md](CONTRIBUTING.md)。
