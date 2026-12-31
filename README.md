# BetterMiPC

面向 **小米电脑管家 `6.0.0.39`、`6.0.2.30` 与 `6.0.2.47`**（Windows x64）的独立开源界面精简优化、后台服务清理与互联维护工具，主体使用 Rust 编写，提供原生图形界面（Slint）与命令行（CLI）双端入口。

![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?style=flat-square)
![Target](https://img.shields.io/badge/Target-XiaomiPCManager%206.0.0.39%20%2F%206.0.2.30%20%2F%206.0.2.47-FF6900?style=flat-square)
![Rust](https://img.shields.io/badge/Rust-Edition%202024-DEA584?style=flat-square)
![License](https://img.shields.io/badge/License-GPL--3.0--or--later-2EA043?style=flat-square)

> **BetterMiPC v1.0.8 支持小米电脑管家 `6.0.0.39`、`6.0.2.30` 与 `6.0.2.47`。** 仅这三个精确版本可在核验通过后使用本机模式；验证范围与已知限制见[验证范围](#验证范围)，升级与兼容细节见[升级与恢复指南](docs/upgrade-recovery.md)与[6.0.2.47 适配记录](docs/compatibility-6.0.2.47.md)。
>
> 推荐预设会删除部分 Windows 服务和计划任务，并默认启用登录守护；工具会跳过受保护的核心互联组件，但不能保证妙享桌面、小米互传或跨端剪贴板在所有环境下都正常。执行前请备份重要数据，并阅读[操作与恢复](#操作与恢复)与[风险说明](DISCLAIMER.md)。

---

## 版本兼容与下载指引

### 1. 版本对照

| BetterMiPC 版本 | 支持的小米电脑管家版本 | 说明 |
|---|---|---|
| [`v1.0.8`](https://github.com/LimitKnow/BetterMiPC/releases/tag/v1.0.8) | **`6.0.0.39`、`6.0.2.30`、`6.0.2.47`** | Windows x64。完善应用时的进程/服务解锁确认：新增「结束全部管家进程并继续」与 CLI `apply --kill-all`，按当前已核验版本目录经 SCM 尝试临时停服并结束目录内管家进程（可能短暂中断互联，完成后按配置尝试恢复）；补充真实锁持有者诊断与 OSD B2 处理 |
| `v1.0.7` | **`6.0.0.39`、`6.0.2.30`、`6.0.2.47`** | Windows x64。新增 `6.0.2.47` 原件摘要校验与适配、后台优化五开关、两个手动操作及独立退托盘自动回收开关（共 8 项）、受限 `Plugins\data` 无损恢复；升级助手扩展至 `6.0.0.39` / `6.0.2.30` → `6.0.2.47` |
| `v1.0.5` ～ `v1.0.6` | **`6.0.0.39`、`6.0.2.30`** | Windows x64。新增版本已用小米签名安装包解出的原件做离线验证，内置 `6.0.0.39 → 6.0.2.30` 升级助手；`v1.0.6` 加固服务待删检测、还原继承 ACL 与脱困工具 |
| `v1.0.0` ～ `v1.0.4` | **`6.0.0.39`** | 使用 `6.0.2.30` 时请升级 BetterMiPC |

#### 验证范围

- **`v1.0.8` 本次本地验证**：216 项 Rust 测试通过（常规 206 项 + `6.0.2.30` 关键副本 4 项 + 升级 5 项 + 本机只读身份检查 1 项），3 项 Node 测试通过；另有 18 项环境相关的 Rust 测试未运行。
- **上版 `v1.0.7` 历史离线样本与计数**：独立解包的 `6.0.0.39`（2710 个文件）与 `6.0.2.47`（2723 个文件）原始样本已验证原件签名、预设反复应用、逐文件还原与 `6.0.0.39 → 6.0.2.47` 迁移；`6.0.2.30` 仅使用关键文件样本，不适用整目录逐文件还原。214 项 Rust 测试与 3 项 Node 测试通过。
- **回收验证**：`6.0.2.47` 本机仅执行过一次手动 WebView2 工作集回收；退托盘自动回收已在 Windows 上用测试窗口验证事件触发路径，并在隔离构建中禁用实际回收操作以验证监听启停，未调用真实 `EmptyWorkingSet` 做日常回收。
- **未实测边界**：真实自动触发回收与手机互联未实测，也未实测对已安装管家应用的持久设置改动；实际应用后的 Windows 服务、计划任务、重启、托盘和 OSD 静默效果仍需在可回退环境验证，**不保证实机可用**；`6.0.2.47` 的 OSD 静默兼容仅属原厂等待分支的预期行为，不保证实际生效。
- **原件校验**：对 `6.0.2.30` / `6.0.2.47` 应用补丁会校验对应原件的 SHA-256，同版本不同构建可能被拒绝。详见[6.0.2.30 适配记录](docs/compatibility-6.0.2.30.md)与[6.0.2.47 适配记录](docs/compatibility-6.0.2.47.md)。
- **`v1.0.8` 进程处理验证边界**：进程/服务解锁、SCM 临时停服与恢复、锁持有者诊断和 OSD B2 处理仅完成隔离/模拟验证，未在管理员真实安装环境执行端到端实测；不将隔离验证视为真实安装下的服务停服/恢复、全部进程解锁或 OSD B2 结果保证，正式使用前仍需在可控实机环境复核。

### 2. 如何查看本机管家版本号

任选其一即可：
- 在小米电脑管家内打开「设置 → 关于」查看版本号；
- 打开安装目录 `C:\Program Files\MI\XiaomiPCManager\`，查看其中的版本子目录名（应为 `6.0.0.39`、`6.0.2.30` 或 `6.0.2.47`）；
- 右键主程序 `XiaomiPCManager.exe` → **属性** → **详细信息**，查看 **文件版本** 是否和版本目录一致。

### 3. 下载方式

- **BetterMiPC 本体**：请从 [GitHub Releases](https://github.com/LimitKnow/BetterMiPC/releases) 下载已发布的对应版本，并使用同页面同批次的 `SHA256SUMS.txt` 核对摘要（或参考下文[从源码构建](#从源码构建与验证)）。
- **小米电脑管家**　优先从[小米官网](https://pc.mi.com/pc-manager-help)获取适用于设备的版本。官网可能提供其他版本。请核对文件和签名，第三方合集里的每个程序都需要分别确认来源。
- **小米电脑管家 `6.0.0.39`（第三方/社区历史版本分流）**：[夸克网盘分享链接](https://pan.quark.cn/s/ae8ce1b1bcf5)（外部第三方网盘链接，不由本项目托管、维护或分发；如链接失效请自行通过官方渠道获取或关注后续适配）。

> **安全与验签提醒（运行前必看）**：本仓库不包含任何小米官方二进制文件，亦不对外部第三方网盘文件的可用性与完整性作担保。下载完成后、**运行或安装前**，请务必右键安装包 → **属性** → **数字签名**，确认签名有效且签名者为 **「北京小米智能科技有限公司」**，并在 **详细信息** 中核对版本；也可在 PowerShell 中执行（替换尖括号占位符为实际文件名）：
>
> ```powershell
> Get-AuthenticodeSignature .\<下载的安装包文件名>.exe | Select-Object Status, @{N='Subject';E={$_.SignerCertificate.Subject}}
> (Get-Item .\<下载的安装包文件名>.exe).VersionInfo | Select-Object FileVersion, ProductVersion
> ```
>
> 部分封装安装程序的版本字段可能与解包后主程序略有差异，安装完成后请再按上方「如何查看本机管家版本号」核对 `XiaomiPCManager.exe` 文件版本与目录名一致，且在支持列表中。

### 4. 版本不匹配或升级时怎么办

- **版本不在支持列表或安装核验失败**：GUI 会自动降级为离线模式（禁用服务、任务、注册表与互联修复），CLI 系统模式会直接拒绝执行。**请勿通过手动修改文件夹名绕过**（程序会同时校验 Windows 安装登记、PE 文件版本资源与小米离线数字签名，未知版本会在写入前被拒绝）。如需支持新版本，可在 GitHub Issues 反馈目标版本号。
- **从 `6.0.0.39` 或 `6.0.2.30` 升级到 `6.0.2.47` 前**（兼容 `6.0.0.39 → 6.0.2.30`），请先在「4. 升级助手」（或 `BetterMiPC_CLI.exe upgrade check` / `prepare`）保存升级前快照，再执行「还原修改」或 `BetterMiPC_CLI.exe revert`。如提示待重启，重启后复核，确认无待恢复项再升级。升级前请按[升级与恢复指南](docs/upgrade-recovery.md)做好安装根之外的完整备份；升级助手兼容向更高受支持版本迁移，拒绝反向降级与未知版本。已经直接覆盖安装且遇到跨版本提示时，请使用「4. 升级助手」核对、归档旧保险箱并启用新版独立保险箱（如 `_bettermipc_vault_6.0.2.47`），切勿自行改名、混用或清空。**升级迁移只恢复界面与后台组的选择，不会自动迁移后台优化五开关与互联自愈等敏感优化；旧版本目录清理也仍需另行显式授权**，请在新版逐项确认后再应用。详见[升级与恢复指南](docs/upgrade-recovery.md)。

---

## 程序界面预览

以下五张截图为本工具的暗色无框 GUI 界面；正文中「深色 / 浅色双主题」等自适应排版说明指小米电脑管家主页，并非本工具界面主题。

### 1. 界面精简（13 处独立「保留 / 隐藏 / 移除」控制）

![界面精简标签页（13 处保留/隐藏/移除控制）](docs/images/gui_ui_tab.png)

### 2. 后台服务与双层互联自愈（含核心互联白名单锁定、`micont_service` 体检与登录守护）

![后台服务与互联标签页（含 micont_service 体检、双层互联自愈与 B1/B2 治理）](docs/images/gui_services_tab.png)

### 3. 执行日志与隔离保险箱管理（含受限 `Plugins\data` 预览/确认修复与永久清空二次确认）

![执行日志与隔离保险箱标签页（含执行日志、保险箱管理与清空二次确认）](docs/images/gui_logs_tab.png)

### 4. 升级助手（`6.0.0.39` / `6.0.2.30` → `6.0.2.47`，含快照归档与旧选择载入）

![升级助手标签页（检查、快照归档、保险箱切换与旧选择载入）](docs/images/gui_upgrade_tab.png)

### 5. 后台优化（五项持久开关、两项手动操作与退托盘自动回收，共 8 项）

![后台优化标签页（五项独立开关、单次 WebView2 内存回收、只读运行状态复查与退托盘自动回收）](docs/images/gui_background_tab.png)

---

## 核心特性

- **13 处界面元素独立三态控制（`保留` / `隐藏` / `移除`）**
  - **隐藏模式**：前端采用 A1 外挂 CSS/JS 隐藏并自适应重排；控制中心采用 A3 BAML 原生 `Visibility="Collapsed"` + 窗口高度 `568px → 468px` 收紧，减少空白区域。
  - **移除模式**：前端额外采用 A2 从 `dist/static/js/main.js` 源码级剔除路由、组件与后台轮询定时器；控制中心与后端扫描额外采用 A3 纯 Rust ECMA-335 IL 重定位补丁停用初始化。
- **小米电脑管家主页自适应自然排版（支持深色 / 浅色双主题；指管家主页，本工具 GUI 为暗色无框界面）**
  - 首页去除 4 张冗余卡片与性能模式四按钮后，顶行自动收紧为全宽电池状态横幅，底行自动舒展为「小米互传 + 妙享桌面」对称双大卡；台式机用户还可将顶部「电池状态卡片」设为隐藏/移除，令双卡自然铺满整个主页，任意部分勾选组合亦自动重算列数与分组间距。
- **10 组后台服务、驱动与残留文件**
  - **B1 逻辑禁用**会按分组停用服务或任务、设置 IFEO `Debugger` 值，或给动态插件加上 `.disabled` 后缀。IFEO 按可执行文件名生效，可能影响其他目录的同名程序。
  - **B2 物理移除**会在预检并备份服务和任务后执行删除。`v1.0.6` 执行前会先通过只读系统预检拦截未收敛 `pending_ops`、WAL 冲突与 `DeleteFlag=1` 待删态，导出 `.reg` 前阻断待删态并经暂存校验原子落盘、拒收含 `DeleteFlag=1` 的毒备份；确认相关服务和任务已删除后，再将同组文件移入保险箱（保留驱动程序存储中的驱动包），同卷还原目录时自动恢复父目录继承 ACL。
- **文件补丁和恢复**在改写前核对内容、生成备份并记录摘要。系统修改另有状态记录，支持按记录重试。清空保险箱会使对应文件失去本地恢复来源。
- **后台优化（5 个可持久化独立开关 + 2 个手动操作 + 1 个独立退托盘自动回收开关，GUI「5. 后台优化」共 8 项）**
  - 五个持久开关默认全部关闭，随「应用 / 还原」持久化，**跨版本升级载入旧选择时也不会自动迁移这五项优化**；GUI 本机模式下的推荐移除与保守隐藏沿用用户已选的远程桌面与小米 AI 服务状态，其余开关按预设重置，GUI「全部保留」重置五项开关（CLI `--preset` 直接采用预设值，五项均关闭）。退托盘自动回收独立于五项持久开关，首次默认关闭，完整条件见[可定制项清单](#可定制项清单)。
  - `停用插件宿主`：将目标目录内 `XiaomiPcHost.exe` 同卷隔离到保险箱以阻止 `MiDeviceService` 拉起；不写全局 IFEO，不影响目录外同名程序，不触碰核心 `XiaomiHost.exe`，但会连带停用手势等托管插件。`仅停用手势插件`：单独将 `Plugins\PluginGesture.dll` 改名为 `.disabled`，保留 `XiaomiPcHost.exe` 其余宿主功能。两项支持离线副本；`XiaomiPcHost.exe` 与手势插件仅在已登记本机模式核验发布者签名，离线副本不验签。
  - `停用远程桌面服务`（`MiRemoteDeskService`）与 `停用小米 AI 服务`（`AIService`）仅在已登记本机安装可用：停用前核验路径与发布者签名并记录原启动类型、`DelayedAutostart` 和是否运行中，不卸载服务、不全局杀进程；关闭开关或还原时按原设置回退并读回复核，外部修改、存在依赖方、内核驱动、待删状态或路径漂移会被拒绝。`AIService` 会影响小爱同学及本地 AI；同目录 `AIBroker.exe` 不会被强杀或改动，可能需要重新登录后才会退出。
  - `OSD 静默兼容`（仅本机已登记 `6.0.2.47` + `MiDeviceService 4.1.1.870`）：原厂没有单独关闭 OSD 监控的配置；B2 移除 OSD 后 `MiDeviceService` 会因缺失 OSD 约每 3 秒记录 `OSD is not running! retry_times: 0`（缺失重试）。本开关**不是关闭监控或零进程方案**：它先备份当前用户 `HKCU\Software\MI\OSD\Switch` 三项值到状态文件，再写入全 `0` 抑制常规按键 OSD 弹窗，并配合「桌面 OSD 提示」保留/恢复已验签的原厂 `OSDLauncher.exe` 与 `OSDUtility.exe`，仅当原厂程序成功拉起并持续常驻时才预期进入原厂静默等待分支以减少缺失重试；监控线程并未停用、实际效果取决于原厂行为并需通过日志/进程复查，**代价是多 1 个 `OSDUtility.exe` 常驻进程，低电量等独立提醒仍可能显示，其他厂商的按键提示（如第三方 CapsLock/NumLock OSD）不受本开关控制**。该开关严格执行 fail-closed 门禁（版本、MiDeviceService 与 OSD 原件哈希/签名、安装路径、同一交互用户会话、注册表值类型、无第三方 IFEO 等），关闭或还原时恢复原值（含原键/值缺失），切回 OSD B1/B2 会自动取消静默。
  - 两个手动操作均需本机已登记安装目录（离线副本不可用）：`单次回收` 在 GUI 或 CLI `auto-trim once` 提供，仅对主程序全部可见窗口已隐藏且身份核实的管家专属 WebView2 子进程执行一次性工作集回收，不结束进程、不改系统设置，内存可能回升；`复查状态` 仅在 GUI 提供，只读扫描进程、四个核心服务、OSD 监控日志及独立服务归属，区分近期 OSD 缺失告警与随后等待记录，并标注未知或权限受限项。
  - `退托盘自动回收`（第 8 项独立开关，CLI `auto-trim start/stop/status/watch/once`）：仅本机已登记且当前会话唯一已核验管家可启动监听，监听期间多 1 个轻量进程，关闭 BetterMiPC 窗口仍继续、管家退出或手动停止即退出；完整条件与回收时机见[可定制项清单](#可定制项清单)中的后台优化说明。
  - 后台优化仅处理上述受控项，不卸载受控服务、不修改厂商二进制，并保护 `MiService`、`MiDeviceService`、`XiaomiService`、`micont_service` 与 `XiaomiHost`、互传/妙享/剪贴板；即使保留核心互联也不保证妙享桌面、小米互传或跨端剪贴板在所有环境下正常。单次回收与退托盘自动回收只对核验后的管家专属 WebView2 调用 `EmptyWorkingSet`，不结束进程、不改系统设置，也不触碰其他应用或核心互联。
- **受限 `Plugins\data` 半移入无损恢复**：仅针对 `6.0.2.47` 旧版中断遗留的未登记 `vault\files\Plugins\data` 半移入状态。需来源版本、保险箱归属与状态一致，且无其他未收敛写前日志或未登记孤儿备份；只按 `6.0.2.47` 出厂 SHA-256 补回缺失静态文件，现用 `rubbish.db` 必须已存在且与保险箱副本逐字节一致（绝不覆盖现用数据库，也不要求 `rubbish.db` 匹配出厂哈希）。通过 GUI「预览修复 / 确认修复」或 CLI `recover-partial-vault` 显式确认执行；冲突、额外文件、重解析点、权限或内容变化都会拒绝并保留双方，不触发常规全量还原，也不改动其余已登记备份。
- **核心互联服务 `micont_service` 体检与修复**
  - `repair-micont` 可单独检查和修复缺失、禁用或停止的服务。该命令可能重建服务或更改其启动、依赖和故障恢复设置。请单独保留原配置，`revert` 不负责撤销这次独立修复。
  - `continuity apply` 调整服务启动顺序与依赖，并创建以 SYSTEM 身份运行的登录守护任务 `\BetterMiPC_ContinuityLogonGuard`。该任务可检查本地互联日志并重启相关服务，详见[隐私说明](SECURITY.md)。可用 `continuity revert` 单独撤销。
- **跨版本升级助手（`6.0.0.39` / `6.0.2.30` → `6.0.2.47`，兼容 `6.0.0.39` → `6.0.2.30`）**：提供 GUI「4. 升级助手」与 CLI `upgrade check / prepare / archive / config`，仅允许向更高受支持版本迁移，拒绝反向降级与未知版本，并能识别旧版独立保险箱（如 `_bettermipc_vault_6.0.2.30`）作为来源或拦截冲突。支持升级前只读核对与快照保存、完整还原后直接启用新版独立保险箱（`_bettermipc_vault_<版本>`）、覆盖升级后按来源版本隔离归档旧保险箱（`_bettermipc_upgrades\<来源版本>\<快照编号>`）、显式二次确认解除已核实的旧 B1 / 后台优化服务停用残留、来源未知旧保险箱安全归档脱困。载入旧快照只恢复明确选择的界面与后台组选项：后台优化五开关重置为关闭、互联自愈默认关闭，**不应期待敏感优化被自动迁移**（退托盘自动回收与两个手动操作不写入配置；退托盘自动回收首次默认关闭，已有监听重开窗口仍可管理）；旧版本目录清理仍需 CLI 显式授权，不会因载入选择自动执行。配置导出写无 BOM UTF-8 JSON 且不自动应用，可能在应用时覆盖现有登录守护会高亮提示。升级快照不是小米电脑管家完整备份，升级前仍需按[升级与恢复指南](docs/upgrade-recovery.md)保留官方安装包、完整安装目录副本与保险箱备份，并评估覆盖风险。

---

## 进程、内存与磁盘瘦身实测

> 下表保留早期版本在 Windows x64、管家 `6.0.0.39` 上的进程内存快照和保险箱大小。合计按进程占用相加，共享页可能重复计入。各行描述早期版本的预期效果，未在 `6.0.2.30` 或 `6.0.2.47` 上重新测量。新增后台优化五开关、OSD 静默兼容与 WebView2 手动/退托盘自动回收不作额外瘦身承诺（OSD 静默兼容会多保留 1 个原厂 `OSDUtility.exe` 常驻进程；退托盘自动回收监听本身也会增加 1 个轻量进程，回收后工作集内存可能回升）。移入同盘保险箱通常不会立即释放磁盘空间。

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
    U --> O["后台优化：5 个持久开关 / 手动回收与只读复查 / 退托盘自动回收"]
    O --> O1["隔离 XiaomiPcHost / 停用 PluginGesture / 停用 MiRemoteDeskService·AIService 并记录原设置"]
    O --> O2["OSD 静默兼容（仅本机 6.0.2.47）：保留原厂 OSD 以期静默等待，不关闭监控"]
    O --> O3["退托盘自动回收：本机单管家会话，见主窗后稳定隐藏 10 秒单次回收"]
    U --> R["recover-partial-vault：受限 Plugins\\data 半移入无损恢复"]
```

---

## 快速开始

### 前置条件

- Windows 10 / Windows 11 (x64)
- 系统操作只支持在 Windows 登记的 **小米电脑管家 `6.0.0.39`、`6.0.2.30` 与 `6.0.2.47`**，并校验管家主程序的版本和小米发布者签名；对 `6.0.2.30` / `6.0.2.47` 应用界面补丁还会核对对应原件的精确 SHA-256。重建互联服务、停用独立服务与 OSD 静默兼容前还会核验相关原件。安装登记或验签失败时请先核对安装来源。
- Release 构建包含管理员权限清单。请只在可信目录内使用可信的安装文件、配置、备份和状态记录。

### 图形界面

1. 解压 Windows 完整包后启动 `BetterMiPC_GUI.exe`（单独分发时文件名为 `BetterMiPC_GUI_v1.0.8.exe`）；从源码构建时运行 `target\release\BetterMiPC_GUI.exe`。核对目标版本和操作模式。界面包含「1. 界面精简」「2. 后台与互联」「3. 日志与保险箱」「4. 升级助手」「5. 后台优化」五个标签页。未通过安装核验的目录按离线模式处理，禁用系统修复入口。
2. 先查看已加载的配置。推荐预设移除 12 处通用界面项，保留首页电池卡，后台分组使用 B2，并启用双层局域网互联修复。**推荐移除和保守隐藏均默认 B2 移除 OSD**。如需键盘状态提示，请在后台服务页将 OSD 改为「保留」；如需减少 B2 移除 OSD 后的缺失重试，可在「5. 后台优化」核对严格条件后开启 `OSD 静默兼容`（仅本机 `6.0.2.47`，默认关闭，会增加 1 个 `OSDUtility.exe` 常驻进程，不关闭监控线程）。后台优化五个持久开关默认关闭，请按需确认；退托盘自动回收为独立会话开关，首次默认关闭，需要时在「5. 后台优化」开启，已有监听可在重开后查看或停止（详见[可定制项清单](#可定制项清单)）；GUI 本机模式下推荐移除与保守隐藏会沿用你已选的远程桌面与小米 AI 服务状态，全部保留会重置五项开关。已有配置按保存的选择加载。
3. 应用后查看执行日志。关闭主窗口时管家可能仍在运行。请从托盘完整退出后再启动管家，或重启 Windows 以加载新文件。若检测到当前版本目录内仍有管家进程或服务，界面会展示确认弹窗：可「取消」、选择「直接继续」；存在非核心目标时还可选择「仅结束非互联进程」（旧保护模式，按弹窗预览确认清单结束非核心驻留进程，确认后出现清单外的新驻留进程会中止）；也可选择「结束全部管家进程并继续」（显式同意仅锁定已核验的当前版本目录，包含确认后新启动的进程及 `XiaomiHost`、OSD 等目录内进程，可能短暂中断设备互联，请先保存工作；目录外同名程序不终止）。若检测到旧版中断遗留的 `Plugins\data` 半移入状态，界面会切到「3. 日志与保险箱」，需先「预览修复」并「确认修复」后再常规应用或还原。出现待删、待重启或冲突提示时，按下方说明核实。

### 命令行

以下 PowerShell 示例按用途单独运行，假定当前目录为完整包解压目录或自行编译的 `target\release` 目录。先查看状态，再决定是否修改。应用新配置前会尝试恢复上次的设置，因此改为「保留」也可能触发还原操作。

```powershell
.\BetterMiPC_CLI.exe status

# 应用推荐预设，并在用户显式授权后按旧保护模式处理目录内非核心驻留进程（按本轮配置筛选，不经过 GUI 预览确认）
.\BetterMiPC_CLI.exe apply --preset recommended --kill-resident

# 或显式按当前已核验版本目录临时停服并结束全部管家进程（可能短暂中断互联，请先保存工作；与 --files-only/--no-kill/--kill-resident 互斥）
.\BetterMiPC_CLI.exe apply --preset recommended --kill-all

# 只隐藏通用界面项，保留后台分组，关闭互联修复
.\BetterMiPC_CLI.exe apply --preset hide --services keep --osd keep --lan-continuity-fix false

# 后台优化：仅停用插件宿主与手势插件（用于离线副本时需改为 --dir 副本版本目录 --files-only）
.\BetterMiPC_CLI.exe apply --preset keep --services keep --osd keep --disable-pchost true --disable-gesture true

# 后台优化（仅本机）：独立停用远程桌面与小米 AI 服务；关闭开关或 revert 会按原设置恢复
.\BetterMiPC_CLI.exe apply --preset keep --services keep --osd keep --disable-remote-desk true --disable-ai-service true

# OSD 静默兼容（仅本机已登记 6.0.2.47，须保留 OSD；未显式传 --osd 时自动设为保留）
.\BetterMiPC_CLI.exe apply --preset keep --services keep --osd keep --osd-quiet true

# 后台优化（仅本机）：退托盘自动回收 WebView2（首次默认关闭；条件见「可定制项清单 → 3. 后台优化」）
.\BetterMiPC_CLI.exe auto-trim start
.\BetterMiPC_CLI.exe auto-trim status
.\BetterMiPC_CLI.exe auto-trim stop

# 显式前台监听（调试用）或手动单次回收（与 GUI 单次回收同门禁）
.\BetterMiPC_CLI.exe auto-trim watch
.\BetterMiPC_CLI.exe auto-trim once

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

# 受限 Plugins\data 半移入无损恢复：先只读预览，按输出命令与确认码再确认（离线副本需加 --dir 副本版本目录 --files-only）
.\BetterMiPC_CLI.exe recover-partial-vault
.\BetterMiPC_CLI.exe recover-partial-vault --confirm (Read-Host '修复确认码')

# 升级助手（6.0.0.39 / 6.0.2.30 → 6.0.2.47，兼容 6.0.0.39 → 6.0.2.30；详见 docs/upgrade-recovery.md）
.\BetterMiPC_CLI.exe upgrade check
.\BetterMiPC_CLI.exe upgrade prepare --confirm (Read-Host '升级前确认码')
.\BetterMiPC_CLI.exe upgrade archive --confirm (Read-Host '覆盖后确认码')
.\BetterMiPC_CLI.exe upgrade archive --clean-b1 --confirm (Read-Host '覆盖后确认码')
.\BetterMiPC_CLI.exe upgrade config --snapshot (Read-Host '完整快照编号') --out .\upgrade-choices.json
```

说明：`单次回收` WebView2 工作集可在 GUI「5. 后台优化」或 CLI `auto-trim once` 执行，`复查状态` 仅在 GUI 提供。`auto-trim start/watch/once` 仅本机已登记安装且当前会话恰有一个已核验管家时可用；`status` 与 `stop` 不依赖管家正在运行；离线副本不可用，详细条件见[可定制项清单](#可定制项清单)。`auto-trim` 子命令本身不额外要求提权，但 Release 版 `BetterMiPC_CLI.exe` / `BetterMiPC_GUI.exe` 内嵌 `requireAdministrator` 管理员清单，启动时会请求 UAC。`--osd-quiet true` 仅限本机已登记 `6.0.2.47`，若同时显式传入 `--osd b1` 或 `--osd b2` 会被预检拒绝；离线副本只支持 `--disable-pchost` 与 `--disable-gesture`，独立服务与 OSD 静默开关不会在离线模式生效。`recover-partial-vault --files-only` 必须同时指定 `--dir`。`apply --kill-all` 与 `--files-only`、`--no-kill`、`--kill-resident` 互斥，`revert` 没有该开关。

**离线副本**请放在单独的父目录中。程序会拒绝对与已登记安装共享产品根目录的副本执行离线修改。显式传入 `--dir` 指向副本的版本目录，并加 `--files-only`。它跳过 Windows 服务、任务及注册表修改，但仍会按预设修改副本中的插件和文件，并在父目录保存保险箱。

```powershell
$copy = 'D:\MiPC-copy\6.0.0.39'  # 示例路径，请替换为实际独立副本的版本目录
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

- **重装后发现旧登录守护。** 启用双层自愈时，工具会核对 v1.0.3 的原始任务定义，匹配后先备份再升级。请勿手动删除同名任务。若上次界面和后台精简已完成、仅互联自愈失败，保留保险箱，在「2. 后台与互联」点击「启用双层自愈」，或运行 `BetterMiPC_CLI.exe continuity apply`。该操作不会重做精简。若已选择还原且提示服务待重启，请先重启 Windows 并再次还原核对。
- **先保存工作与解锁选项。** 系统模式默认只向目标安装内相关程序的窗口发送正常关闭请求。`--no-kill` 可跳过窗口关闭请求，B1/B2 仍可能停用或删除服务。若当前版本目录仍有管家进程或服务，建议先从托盘彻底退出再操作，也可在界面弹窗或 CLI 中显式选择解锁方式：`apply --kill-all` / GUI「结束全部管家进程并继续」仅锁定已核验的当前版本目录，包含确认后新启动的进程及 `XiaomiHost`、OSD 等目录内进程，可能短暂中断妙享桌面、小米互传或跨端剪贴板，请先保存工作；它不按进程名全局查杀，目录外同名程序不终止，也不触碰目录外 `MiService` / `MiDeviceService`。`apply --kill-resident` 与 GUI「仅结束非互联进程」（仅在存在非核心目标时显示）同属旧保护模式，只结束目标目录内的非核心驻留进程、跳过核心互联宿主与服务：其中 GUI 按弹窗预览时列出的确认清单执行，确认后出现清单外的新驻留进程会中止；CLI `--kill-resident` 不经过 GUI 预览确认，而是按本轮配置筛选当前目录内的非核心驻留进程后结束。`apply --kill-all` 与 `--files-only`、`--no-kill`、`--kill-resident` 互斥，`revert` 不提供这些开关。**上述任一模式都不保证解除全部占用**（如核心宿主、目录外程序、内核或安全软件占用），遇到占用仍需退出管家、关闭外部程序或重启后重试；降低触发 `DeleteFlag=1` 待删锁定的概率仍需尽量退出管家。
- **服务临时停止与恢复。** 使用 `apply --kill-all` / GUI「结束全部管家进程并继续」时，程序会先通过 SCM 按依赖关系尝试临时停止当前版本目录内的匹配服务（不改启动类型，跳过驱动、路径漂移、待删、已禁用、非运行或存在目录外活动依赖的服务并保护其进程），随后核验路径并结束目录内进程；无论成功或失败，完成后都会按当前配置尝试恢复原本运行且未被禁用/移除的服务，不启动原本已停的服务。旧保护模式不执行临时停服，同样不能保证解除核心宿主或目录外占用。受外部活动依赖、SCM 拒绝、停止状态未决或其他程序占用影响，**不能保证所有文件占用都可解除**；恢复失败或未决项会在执行日志与错误信息中如实列出，若未恢复请查看日志并重启 Windows 或人工核对服务。该临时停服/恢复独立于可选的局域网互联自愈策略（`continuity` / `--lan-continuity-fix`），不会自动启用或替代后者，后者仍由 `continuity apply/revert` 单独管理。
- **锁占用诊断与 OSD B2 处理。** 文件仍被占用而中止时，程序会尝试通过 Windows Restart Manager 只读列出实际锁持有者（PID、服务名及目录内外位置），并在恢复临时停止的服务之前采集快照，避免把恢复后重启的宿主误判为锁持有者；中止前目录内运行进程仅作观察记录，不等同于实际锁持有者，Restart Manager 未返回或不可用时会如实标注（可能来自目录句柄、内核/安全软件或瞬时句柄）。全量模式下执行 OSD B2 时，程序按写前日志先移走 `OSDLauncher.exe`，再精准终止并复检根目录 `OSDUtility.exe` 以打断外部机制快速重拉；若启动器未移走、终止未确认或仍有残留，则中止移出 `OSDUtility.exe` 并保留可还原记录，不报成功。
- **后台优化开关与 OSD 静默兼容。** 五个持久开关默认关闭，随「应用 / 还原」持久化，升级载入旧选择时不会自动迁移。`停用插件宿主`/`仅停用手势插件`只操作目标目录内文件，本机模式核验发布者签名、离线副本不验签；`停用远程桌面服务`/`停用小米 AI 服务`仅本机可用，停用前记录原启动类型、`DelayedAutostart` 与运行状态，关闭开关或还原时按原设置恢复（原本已禁用则不会擅自启用），遇到依赖方、内核驱动、待删状态或外部修改冲突会拒绝覆盖。`OSD 静默兼容`仅限本机已登记 `6.0.2.47` + `MiDeviceService 4.1.1.870`，会先备份并写入当前用户 `HKCU\Software\MI\OSD\Switch` 三项为 `0`，保留或恢复已验签原厂 OSD 文件；该模式**多保留 1 个 `OSDUtility.exe` 常驻进程**，不关闭监控线程、不是零进程方案，低电量等独立提醒与其他厂商按键提示不受控，具体门禁与效果边界见[可定制项清单](#可定制项清单)和[安全与隐私说明](SECURITY.md)。
- **退托盘自动回收 WebView2。** 独立会话开关首次默认关闭，设置不落盘；可在 GUI 或 CLI `auto-trim start/stop/status/watch/once` 管理，`status` 与 `stop` 不依赖管家正在运行，仅本机应用或还原前会先停止当前监听。完整条件与回收边界见[可定制项清单](#可定制项清单)与[安全与隐私说明](SECURITY.md)。
- **受限 `Plugins\data` 半移入无损恢复。** 仅当 `status` 检测到 `6.0.2.47` 的未登记 `vault\files\Plugins\data` 半移入且全部校验通过时提供。先在 GUI「3. 日志与保险箱」点击「预览修复」核对补回清单与现用 `rubbish.db` 逐字节一致性，或运行 `BetterMiPC_CLI.exe recover-partial-vault` 只读预览；确认后再「确认修复」或带 `--confirm` 执行。只补缺失的静态文件并清理解除占用后的重复副本，**绝不覆盖现用 `rubbish.db`、不改动其余已登记备份**，也不等同于常规 `revert`；存在冲突、额外文件、重解析点、校验失败或进程持续占用时一律拒绝并保留双方。
- **保留备份和清单。** A1、A2、A3 会先在内存中计算补丁，再分步提交。版本目录内的 `.bettermipc-patches.json` 记录原件和输出的长度、SHA-256。对于只有 `.orig.bak` 的旧版备份，若现用文件与备份不同，需要根据配置重放补丁并逐字节核对。不能确认归属时请保留两份文件和旧配置，不要删除状态文件绕过拦截。
- **确认保险箱的来源。** 默认使用版本目录旁的 `_bettermipc_vault`，该目录不存在时会沿用已有的 `_mipcm_slimmer_vault`。经升级助手确认切换后，新版使用版本独立目录 `_bettermipc_vault_<版本>`（如 `_bettermipc_vault_6.0.2.30`、`_bettermipc_vault_6.0.2.47`），旧保险箱原地保留、快照按来源版本存入 `_bettermipc_upgrades\<来源版本>\<快照编号>`。请使用 `v1.0.5` 及以上版本操作独立保险箱；`6.0.2.47` 需要支持三版的 `v1.0.7`，切勿用清空操作处理跨版本冲突。详见[升级与恢复指南](docs/upgrade-recovery.md)。
- **区分部分成功与完成。** 文件、系统服务、计划任务、后台优化与互联修复分别记录进度，整次操作不会自动一起回滚。后台优化通过 `background_opt_state.json` 写前日志保留未收敛记录；OSD 静默写入或还原失败也会保留状态供重试。遇到文件占用请解除占用后重试。服务待删或导入后待重启时，请保留记录，重启 Windows 后重新查看状态。如正在还原，请再次运行 `revert` 核实并继续处理。若外部程序已更改配置或任务定义，应先核实冲突，避免覆盖新设置。
- **毒 `.reg` 与孤儿待删键脱困。** `v1.0.6` 在改写文件前执行只读系统预检，且 `revert` 在 Step 0 对账失败时立即中止（Fail-Fast），避免移回保险箱引发裂脑状态。若历史操作遗留含 `DeleteFlag=1` 的毒 `.reg` 或孤儿待删键，可运行 `BetterMiPC_CLI.exe recover-service-backup --mode drop`（将毒 `.reg` 隔离改名为 `.poisoned.bak`、清理孤儿键与滞留状态并重置同组已存在目录继承权限）或 `--mode rebuild`（校验小米发布者签名后重建白名单 Win32 服务；内核驱动 `netfilter2` 显式拒绝自动重建并引导官方安装包修复）。
- **永久清理无法撤销。** `purge-vault` 默认只列出来源版本、保险箱路径和待清理项；后台优化隔离的受控文件不在清空清单内，会原样保留恢复来源。确认已另存必要文件后，才考虑运行 `purge-vault --confirm`（需在交互式终端操作），复核列表并按提示输入 `PURGE`。程序在锁内复核并逐项记录结果。中断时已删除的项目无法用 `revert` 找回，保留状态并重新预览剩余项目。
- **分享截图与排障材料前先脱敏。** 界面、报告和日志可能包含本机路径、用户名、机器/设备名、磁盘卷标、会话时间、PID 及进程/服务/注册表状态；请按需遮盖或移除，不要上传真实登录日志、完整保险箱、升级快照、服务 `.reg`/任务 XML、厂商二进制或本机证据导出。详见[安全与隐私说明](SECURITY.md)。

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

OSD 独立于 `--services`。选择 `--osd b2` 时，两个程序移入保险箱，A2 移除「工具 → OSD 设置」、页面组件和 CapsLock / NumLock 的读写与订阅，A3 停用 OSD 专用请求处理。经 GUI「结束全部管家进程并继续」/ CLI `apply --kill-all` 执行 OSD B2 时，程序先移走 `OSDLauncher.exe`，再精准终止并复检根目录 `OSDUtility.exe` 后才移出后者；若启动器未移走、终止失败或仍有残留会中止并保留可还原记录。直接 B2 移除后 `MiDeviceService` 会约每 3 秒记录一次 `OSD is not running! retry_times: 0`；如需保留原厂 OSD 并减少这种缺失重试，可在「5. 后台优化」核对严格条件后开启 `OSD 静默兼容`（仅本机 `6.0.2.47`，会自动将 OSD 置为保留，切换回 B1/B2 会自动取消静默并恢复当前用户原开关；具体边界见上文与 `SECURITY.md`）。选择 `--osd b1` 或 `--osd keep` 会保留设置页及其逻辑。快捷键指南与控制中心共用的服务状态不受该选项影响。

### 3. 后台优化（5 个持久开关 + 2 个手动操作 + 1 个退托盘自动回收开关，共 8 项）

| 功能 | CLI 参数 / GUI | 默认 | 说明 |
|---|---|---|---|
| 停用插件宿主 | `--disable-pchost` / 「停用插件宿主」 | 关闭 | 将目标目录内 `XiaomiPcHost.exe` 隔离到保险箱，阻止 `MiDeviceService` 拉起；不写全局 IFEO，不影响目录外同名程序，不触碰 `XiaomiHost.exe`；会连带停用手势等托管插件；支持离线副本，仅本机模式验签、离线不验签 |
| 仅停用手势插件 | `--disable-gesture` / 「仅停用手势插件」 | 关闭 | 单独将 `Plugins\PluginGesture.dll` 改名为 `.disabled`，保留 `XiaomiPcHost.exe` 其余功能；支持离线副本，仅本机模式验签、离线不验签 |
| 停用远程桌面服务 | `--disable-remote-desk` / 「停用远程桌面服务」 | 关闭 | 仅本机；停用 `MiRemoteDeskService` 并保留原启动类型、`DelayedAutostart`、运行态用于还原，不卸载服务、不全局杀进程 |
| 停用小米 AI 服务 | `--disable-ai-service` / 「停用小米 AI 服务」 | 关闭 | 仅本机；停用 `AIService`（影响小爱同学及本地 AI），保留原设置用于还原；不卸载、不改动或强杀同目录 `AIBroker.exe`，后者可能要重新登录后才退出 |
| OSD 静默兼容 | `--osd-quiet` / 「OSD 静默兼容」 | 关闭 | 仅本机已登记 `6.0.2.47` + `MiDeviceService 4.1.1.870`，且须将 OSD 设为保留；先备份再写入当前用户 `HKCU\Software\MI\OSD\Switch` 三项为 `0`，恢复/保留原厂 OSD 文件；严格 fail-closed 门禁，代价与效果边界见上文 |
| 退托盘自动回收 | `auto-trim start/stop/status/watch/once` / 「退托盘自动回收」 | 首次关闭 | 独立会话开关，不随应用/还原或升级迁移；仅本机已登记且当前会话唯一已核验管家可启动监听；详见本表下方说明 |

`单次回收` 在 GUI 与 CLI `auto-trim once` 提供，`复查状态` 仅在 GUI 提供，均要求已登记本机安装（离线副本不可用）：`单次回收` 仅对主程序全部可见窗口已隐藏、身份核实的管家专属 WebView2 子进程执行一次性工作集回收，不结束进程、不改系统设置，内存可能回升；`复查状态` 严格只读扫描进程、四个核心服务、OSD 监控日志与独立服务归属，区分近期 OSD 缺失告警与随后等待记录，并显示未知/权限受限项。五个持久开关默认全部关闭，跨版本升级不会自动迁移；GUI 本机模式下的推荐移除与保守隐藏沿用已选的远程桌面与小米 AI 服务状态，GUI 全部保留重置五项开关。

**退托盘自动回收（第 8 项，独立会话开关）。** 首次默认关闭，设置不写入配置、状态文件或注册表，不随应用/还原或升级迁移；已有监听运行期间关闭并重开 BetterMiPC 窗口，GUI 会读取共享内存状态并继续显示该监听，可随时停止。仅本机已登记安装且当前 Windows 会话恰有 1 个已核验的管家主进程时可启动监听（未运行、多个或归属不明时直接报错，不做后台轮询等待）；`auto-trim status` 与 `stop` 不依赖管家正在运行。开启后新增 1 个同源轻量监听进程（不加载界面、不弹窗），不自启、不安装计划任务或 Windows 服务、不写持久化路径；关闭 BetterMiPC 窗口后监听仍有效，管家退出或手动停止（GUI「停止监听」或 CLI `auto-trim stop`）后监听退出；仅本机应用或还原前会先停止当前会话监听。监听基于 WinEvent 事件驱动（空闲不轮询），须先看到真实管家主窗口，之后所有会阻断回收的可见窗口（含控制中心等浮窗）消失并连续稳定隐藏 **10 秒**，才对身份核实的管家专属 WebView2 子进程执行**一次**工作集回收（`EmptyWorkingSet`）；重开主窗口或出现可见浮窗/辅助窗立即取消，最小化不回收，每次隐藏周期最多回收一次，不结束进程、不改系统设置；回收后工作集内存可能回升，不保证持续收益。CLI 子命令为 `auto-trim start/stop/status/watch/once`：`status` 查看绑定管家 PID、监听进程自身实时私有工作集、回收次数与最近摘要，`watch` 为显式前台监听，`once` 为手动单次回收。离线副本不可用。Release 版内嵌 `requireAdministrator` 管理员清单，启动时会请求 UAC。

### 4. B1/B2 清理排除项

- **核心服务**：`MiService`、`micont_service`、`XiaomiService`、`MiDeviceService`
- **核心进程与互联三件套**：`XiaomiPCManager.exe/.dll`、`XiaomiHost.exe`、`XiaomiClipboard.exe/.dll`、`MiSmartShareHost.exe`、`MiSmartShareDevice.exe`、`MiScreenShare.exe`、`MiDropTransfer.dll`、`MiDropShellExt.dll`、`micont_service.exe`、`micont_rtm.dll`、`MiSmartShareDLL.dll`、`MiSmartShareClrWrapper.dll`、`MiSSO.dll`
- **`MiSmartShareDLL.dll` 静态导入 DLL**：`OneTrackDll.dll`、`MiEventTrack.dll`、`Update.dll`、`MiPlayPCAudioDll.dll`、`MiDistributedCamera.dll`、`MiDistributedFileServer.dll`、`MiDistributedAudio.dll`、`dist_handoff_sys_sdk.dll`、`dist_data_sdk.dll`、`dist_hw_srv_sdk.dll`、`lyra_dist_srv_sdk.dll`
- **后台优化受控范围**仅限 `XiaomiPcHost.exe`、`Plugins\PluginGesture.dll`、`MiRemoteDeskService`、`AIService` 与 OSD 静默状态，不扩展到上述核心服务、互联进程或静态导入 DLL；它也不修改厂商二进制或卸载受控服务。单次回收与退托盘自动回收只对核验后的管家专属 WebView2 子进程调用 `EmptyWorkingSet`，不结束进程、不改系统设置。

---

## 从源码构建与验证

使用 Rust `1.100.0`（Edition 2024）与 MSVC 工具链。默认测试显式跳过需要本机安装或真实样本的用例。仅在具备相应安装及基线文件的受控环境中运行 `--include-ignored`，详见[贡献指南](CONTRIBUTING.md)。

```powershell
# 静态代码检查（零告警门禁）
cargo clippy --locked --all-targets -- -D warnings

# 运行常规测试
cargo test --locked --all-targets

# 单独验证真实副本或独立解包样本前，按贡献指南准备基线与 Node.js（示例路径请替换为实际独立副本）
$env:BETTERMIPC_SAMPLE_60039 = 'D:\MiPC-copy\6.0.0.39'
$env:BETTERMIPC_SAMPLE_60230 = 'D:\MiPC-copy\6.0.2.30'
$env:BETTERMIPC_SAMPLE_60247 = 'D:\MiPC-copy\6.0.2.47'
cargo test --locked --all-targets -- --include-ignored
cargo test --locked --test real_6_0_2_47_verification -- --ignored
node --test tests/header_actions.cjs

# 编译 Release 优化产物（自动嵌入 UAC 清单；rustc 逆序匹配 --remap-path-prefix，宽前缀须放前面、精确路径放后面）
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=/build --remap-path-prefix=$PWD=/src --remap-path-prefix=$env:USERPROFILE\.cargo\registry\src=/cargo/registry -C link-arg=/PDBALTPATH:%_PDB%"
cargo build --release --locked
```

产物位于 `target\release\BetterMiPC_GUI.exe` 与 `target\release\BetterMiPC_CLI.exe`。若构建路径含空格或自定义了 `CARGO_TARGET_DIR`，请改用 `CARGO_ENCODED_RUSTFLAGS`（详见 `.github/workflows/release.yml`）。调试时可设置环境变量 `BETTERMIPC_SKIP_MANIFEST=1` 跳过清单嵌入，或设置 `BETTERMIPC_NO_ELEVATE=1` 跳过运行时自提权。

`BETTERMIPC_SAMPLE_60039` / `BETTERMIPC_SAMPLE_60230` / `BETTERMIPC_SAMPLE_60247` 分别指向三版样本目录，其中 `6.0.2.30` 仅需关键文件样本。完整验证范围见[验证范围](#验证范围)。

---

## 文档导航、协议与免责声明

- **开源协议**：本项目源代码依据 [GNU General Public License v3.0 or later (LICENSE)](LICENSE) 开源；按 GPL 分发含 Slint 的组合 GUI 产物时整体受 GPL-3.0-only 约束，详见 [DISCLAIMER.md](DISCLAIMER.md)。
- **免责声明**：使用或分发前请务必完整阅读 [DISCLAIMER.md](DISCLAIMER.md)。
- **安全与隐私**：详见 [SECURITY.md](SECURITY.md)。
- **版本记录与贡献**：详见 [CHANGELOG.md](CHANGELOG.md) 与 [CONTRIBUTING.md](CONTRIBUTING.md)。
- **新版适配与升级指南**：详见 [6.0.2.30 适配记录](docs/compatibility-6.0.2.30.md)、[6.0.2.47 适配记录](docs/compatibility-6.0.2.47.md) 与 [升级与恢复指南](docs/upgrade-recovery.md)。
