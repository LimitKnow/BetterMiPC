# Changelog

All notable changes to **BetterMiPC** will be documented in this file.

## [1.0.8] - 2026-12-31

- 应用确认弹窗提供「取消」「直接继续」；存在非核心目标时可选择「仅结束非互联进程」，按弹窗预览清单结束，确认后出现清单外的新驻留进程会中止。新增「结束全部管家进程并继续」，锁定当前已核验版本目录，包含确认后新启动的进程及 `XiaomiHost`、OSD 等，可能短暂中断设备互联，请先保存工作；目录外同名程序不终止。
- CLI 新增 `apply --kill-all`，与 `--files-only`、`--no-kill`、`--kill-resident` 互斥，`revert` 没有该开关。`--kill-resident` 按本轮配置筛选当前目录内非核心驻留进程，不经过 GUI 预览确认。
- 全量模式经 SCM 按依赖尝试临时停止当前版本目录内匹配服务，完成后按配置尝试恢复；不能保证解除全部占用或恢复全部服务，未恢复请查看日志。该机制与可选的局域网互联自愈策略不同。
- 文件占用中止时补充实际锁持有者诊断；OSD B2 在全量模式下先移走 `OSDLauncher.exe`，确认结束根目录 `OSDUtility.exe` 后才移走，失败或仍有残留会中止并保留可还原记录。
- 移除不再使用的 `sysinfo` 直接依赖。
- 进程处理仅完成隔离与模拟验证，未在管理员真实安装环境执行端到端实测。

## [1.0.7] - 2026-12-30

### 新增
- **小米电脑管家 `6.0.2.47` 适配（三版支持）**：在 Windows x64 上同时支持 `6.0.0.39`、`6.0.2.30`、`6.0.2.47`。
  - 新增 `6.0.2.47` 前端 A2 规则；对 `6.0.2.30` / `6.0.2.47` 应用 A1/A2/A3 补丁时核对对应原件的长度与 SHA-256，未知版本、原件不符或跨版本混用会在任何写入前停止。三版均保持核心互联保护名单与 `MiSmartShare\handoff\handoff_svc.exe` 路径处理。
  - 已验证范围、样本限制与未测项见[README 验证范围](README.md#验证范围)；适配细节详见 `docs/compatibility-6.0.2.47.md`。
- **后台优化（GUI「5. 后台优化」页）**：新增 5 个默认关闭、随应用/还原持久化的独立开关、2 个手动操作以及 1 个独立的退托盘自动回收开关（共 8 项）。
  - `disable_pchost`（`--disable-pchost`）：将目标目录内 `XiaomiPcHost.exe` 同卷隔离到保险箱，阻止 `MiDeviceService` 拉起；不写全局 IFEO、不影响目录外同名程序、不触碰 `XiaomiHost.exe` 或互传/妙享/剪贴板。
  - `disable_gesture`（`--disable-gesture`）：单独把 `Plugins\PluginGesture.dll` 改名为 `.disabled`，保留插件宿主其余功能；以上两项支持离线副本，仅本机模式核验发布者签名、离线副本不验签。
  - `disable_remote_desk` / `disable_ai_service`（`--disable-remote-desk` / `--disable-ai-service`）：仅本机停用/恢复 `MiRemoteDeskService` / `AIService`，停用前核验登记路径、二进制与发布者签名，不卸载服务、不全局杀进程；记录并保留原启动类型、`DelayedAutostart` 与运行状态，关闭开关或还原时按原设置回退并读回复核。遇到依赖方、内核驱动、待删状态、外部修改或路径漂移会拒绝覆盖；`AIService` 的 `AIBroker.exe` 行为已明确告知但不会被强改或强杀。
  - `osd_quiet`（`--osd-quiet`，仅本机已登记 `6.0.2.47` + `MiDeviceService 4.1.1.870`）：严格 fail-closed 门禁下先备份当前用户 `HKCU\Software\MI\OSD\Switch` 三项原值到状态文件，再写入全 `0`，并配合将 OSD 设为保留来恢复/保留已验签原厂 `OSDLauncher.exe`/`OSDUtility.exe`。B2 移除导致的是约每 3 秒的 OSD 缺失重试；本开关保留原厂 OSD 以期进入原厂静默等待分支，不关闭监控线程也非零进程方案，代价是多 1 个 `OSDUtility.exe` 常驻进程，低电量等独立提醒与其他厂商按键提示不受控；实际效果需日志/进程复查，关闭或还原时无损恢复原值（含原键/值缺失），切回 OSD B1/B2 自动取消静默。
  - 运行状态复查的 OSD 日志诊断补充区分近期 `OSD is not running!` 缺失告警与后续 `MonitorOSDUtility wait INFINITE` 等待记录，并结合当前版本 `OSDUtility.exe` 是否存活判断等待态是否可核实（历史、无法核实或仅见启动器时不视为已持续等待）。
  - 两个手动操作（要求已登记本机安装；`单次回收` 在 GUI 或 CLI `auto-trim once` 提供，`复查状态` 仅在 GUI 提供）：一次性 WebView2 工作集回收仅在主程序全部可见窗口已隐藏且进程身份核实后执行，不结束进程、不改系统设置、不保证长期内存收益；只读运行复查扫描进程、四个核心服务、OSD 监控日志与独立服务归属，明确标注未知/权限受限项。
  - 独立退托盘自动回收（GUI 第 8 项 + CLI `auto-trim start/stop/status/watch/once`）：首次默认关闭、设置不写入持久化配置，已有监听在重开 BetterMiPC 窗口后仍可识别与管理；仅本机已登记安装且当前会话恰有 1 个已核验管家时可启动监听（`status` / `stop` 不依赖管家正在运行），仅本机应用或还原前先停止监听；开启后新增 1 个同源轻量监听进程，不自启、不安装计划任务或服务，关闭 BetterMiPC 窗口后仍有效，管家退出或手动停止后监听退出。先看到真实主窗口、随后可见窗口稳定隐藏 10 秒才执行一次 WebView2 工作集回收，重开立即取消，最小化不回收，只调用 `EmptyWorkingSet`、不结束进程、不改系统设置，内存可能回升、不保证持续收益。Release 版内嵌管理员权限清单，启动会请求 UAC。
  - 新增 `background_opt_state.json` 状态与写前日志对账，限定并保护受控路径与服务名单；`purge-vault` 保留后台优化隔离的受控文件，不纳入清空清单。
- **受限 `Plugins\data` 半移入无损恢复**：新增 CLI `recover-partial-vault`（预览只读，显式 `--confirm` 执行）与 GUI「预览修复 / 确认修复」。
  - 仅处理 `6.0.2.47` 未登记的 `vault\files\Plugins\data` 半移入状态；校验来源版本、保险箱归属、写前日志与其他已登记备份，按 `6.0.2.47` 出厂 SHA-256 只补缺失静态文件；现用 `rubbish.db` 需已存在并与保险箱副本逐字节一致，绝不覆盖现用数据库，也不强制要求其出厂哈希。冲突、额外文件、重解析点、占用或状态漂移一律拒绝并保留双方，不触发常规全量还原。
- **三版本升级助手**：支持 `6.0.0.39` / `6.0.2.30` → `6.0.2.47`，兼容 `6.0.0.39` → `6.0.2.30`；仅允许向更高受支持版本迁移，拒绝反向降级与未知版本迁移。
  - 识别 `_bettermipc_vault_6.0.2.30` 等旧版独立保险箱作为升级来源，并在旧版独立保险箱缺少归属记录、与共享保险箱冲突或存在重复共享保险箱时显式阻塞；快照按来源版本存于 `_bettermipc_upgrades\<来源版本>\<快照编号>`。
  - 载入旧快照仅恢复界面与后台组选项；后台优化五开关重置为关闭、互联自愈关闭，**敏感优化不会被自动迁移**（退托盘自动回收与两个手动操作不写入配置；退托盘自动回收首次默认关闭，已有监听重开窗口仍可管理），旧版本目录清理仍需另行显式授权。升级检查覆盖后台优化写前日志、`MiRemoteDeskService`/`AIService` 停用残留与旧版本路径；`upgrade archive --clean-b1` / GUI 二次确认可解除已核实残留并恢复原服务启动设置。
  - 升级助手不运行安装程序、不导入旧服务/任务/文件、不降级管家；文档补充完整备份建议与升级风险说明（快照不是完整备份）。

### 修复
- 后台优化与后台服务在写前日志 `PendingOp` 对账中更保守：仅当保险箱侧未产生目标或可确认无残留时才清除记录，避免文件/服务部分完成后丢失回滚依据；OSD 文件还原按先 `OSDUtility.exe` 后 `OSDLauncher.exe` 顺序，降低竞态。
- 应用/还原在提交文件与组件前增加计划目标路径占用检测，避免文件锁导致半提交；后台优化保留文件、插件与服务身份映射并拒绝重解析点、内容冲突和外部修改。
- 升级检查可识别旧版后台优化停用服务与旧版本引用；`v1.0.6` 的 `DeleteFlag=1` 拦截、毒 `.reg` 脱困、`revert` Step 0 Fail-Fast、同卷还原恢复继承 ACL 与 B2 驻留进程确认机制保持有效。

### 文档与验证
- 新增 `docs/compatibility-6.0.2.47.md`，同步更新 `README.md`、`docs/upgrade-recovery.md`、`CONTRIBUTING.md`、`DISCLAIMER.md`、`SECURITY.md`。保留原有免责声明与历史更新记录；README 保留既有截图文件名并新增 `docs/images/gui_background_tab.png` 引用（图像由维护者更新/提供）。
- 新增 `tests/real_6_0_2_47_verification.rs` 及相关模块回归用例，覆盖三版原件摘要、未知版本零写入、跨版本保险箱隔离、后台优化预检/回滚、受限 `Plugins\data` 预览与确认、OSD 静默门禁与写前备份等离线/模拟路径。测试与实机覆盖边界见[README 验证范围](README.md#验证范围)。

## [1.0.6] - 2026-12-20

### 修复
- **阻断 `DeleteFlag=1` 服务误判、毒 `.reg` 导出与恢复死循环**：
  - `query_service_info()` 在 `sc qc` / `sc query` 返回成功时同步交叉核查注册表 `DeleteFlag`，细分 `PendingDeleteInScm`（SCM 仍持有服务句柄）与 `OrphanPendingDelete`（SCM=`1060` 但注册表残留 `DeleteFlag=1`）；同步调整 `continuity` 区分孤儿待删键与 SCM 持有待删锁。
  - B2 导出服务 `.reg` 前强制校验不存在 `DeleteFlag=1`，并通过同目录临时文件验证后再原子落盘；`validated_reg_start_mode()` 与升级检查显式拒收含 `DeleteFlag=1` 的毒 `.reg` 备份。
  - 修复 `confirm_service_import()` 与 `revert_impl()` Step 6 死循环：遇到 `OrphanPendingDelete` 时自动清理孤儿键并销账 `PendingOp::RevertServiceImport`，若 `.reg` 含 `DeleteFlag=1` 则拒绝再次回灌。
- **消除半提交裂脑状态与还原后 ACL 污染**：
  - 新增 `preflight_apply_system()` 与 `preflight_revert_system()`，在 `file_plan.commit()` 与窗口关闭前完整核查未收敛 `pending_ops`、待删服务及待导入 `.reg` 合法性；`revert_impl()` 在 Step 0 对账产生 `failures` 时立即 Fail-Fast，不再将保险箱目录移回安装路径。
  - 修复 `restore_from_vault()` 同卷 `fs::rename` 将保险箱受保护 DACL（`D:P`）带回安装目录的问题：改回原路径后使用初始化空 `ACL` + `UNPROTECTED_DACL_SECURITY_INFORMATION`（绝不写入 NULL DACL）递归清除 `SE_DACL_PROTECTED` 并恢复父目录继承权限。

### 新增
- **毒 `.reg` 脱困命令 `recover-service-backup`**：提供 `--mode drop`（清理孤儿键、隔离毒 `.reg` 为 `.poisoned.bak`、清理滞留记录并重置同组已存在目录继承权限）与 `--mode rebuild`（对白名单内 Win32 服务核验小米发布者签名后通过 `sc create` 重建，内核驱动 `netfilter2` 显式拒绝自动重建并引导官方修复）。
- **B2 服务移除驻留进程预警与确认机制**：`status` 枚举目标目录内影响服务卸载的驻留进程；GUI 在应用含 B2 服务移除的配置且检测到托盘/宿主进程时弹出操作内确认条（可取消先从托盘退出、直接继续或确认结束驻留进程），CLI 新增 `apply --kill-resident`。
- **回归测试矩阵**：补充 `sc qc` 成功+`DeleteFlag=1` 拦截、毒 `.reg` 拒收、孤儿待删键自愈与防死循环、Step 0 Fail-Fast、预检零文件副作用以及 Windows 还原继承 ACL 回归测试。
- **文档与指南同步**：同步更新 `README.md`、`SECURITY.md`、`DISCLAIMER.md`、`CONTRIBUTING.md`、`docs/compatibility-6.0.2.30.md` 与 `docs/upgrade-recovery.md`，完整记录 `v1.0.6` 安全边界、脱困命令与驻留进程交互。

## [1.0.5] - 2026-12-20

- 新增小米电脑管家 `6.0.2.30` 适配，保留 `6.0.0.39`。本机模式继续核验登记路径、版本资源和小米发布者签名。
- 为新版单独处理首页、反馈、工具页、顶栏按钮和 OSD 设置。顶栏显示下载进度时沿用隐藏选项。推荐预设仍保留电池卡，推荐和保守预设仍默认移除 OSD。
- 新增「4. 升级助手」与 CLI `upgrade check / prepare / archive / config`，支持 `6.0.0.39 → 6.0.2.30` 单向迁移与保险箱隔离（`_bettermipc_vault_<版本>`、`_bettermipc_upgrades`、`bettermipc-owner.json`）：
  - 升级前核对备份、待重启记录、可用空间与系统状态（覆盖全部核心互联服务启动路径与规范化任务 XML），支持一键复制报告。
  - 覆盖安装后支持：已完整还原时轻量直接切换；含旧备份时独立归档（失败自动清理 `.pending-*` 暂存）；存在已核实旧 B1 残留时经二次确认（GUI 或 CLI `--clean-b1`）先行解除再切换；来源未知旧保险箱安全归档脱困而不锁死。
  - 保留旧版「清空保险箱」历史下的 `source_version` 与当前版本补丁清单归属，避免升级至 `v1.0.5` 或清空保险箱后误锁。
  - 仅迁移明确选择的界面和后台选项，`upgrade config --out` 直接写无 BOM UTF-8 且 `load_from_file` 兼容 UTF-8 BOM；若载入选择会关闭已保留的登录守护收据，界面显式发出警示。
- 新版应用补丁前核对对应原文件的 SHA-256。增加两种受支持版本间的保险箱冲突、原件混用、升级迁移与真实文件副本回归测试。
- `6.0.2.30` 与升级助手已完成离线文件副本、内存系统模拟与无窗口软件渲染验证。真实覆盖安装下的 Windows 服务、计划任务、手机互联和重启行为尚待实机验证。升级与迁移操作详见[升级与恢复指南](docs/upgrade-recovery.md)与[适配记录](docs/compatibility-6.0.2.30.md)。

## [1.0.4] - 2026-12-16

### 使用方式变化

- 「推荐移除」和「保守隐藏」默认对 OSD 使用 B2。「全部保留」和已有配置沿用原选择。B2 同时移除「工具 → OSD 设置」、页面组件和通知开关逻辑，停用管家内对应的专用请求处理。
- 系统操作限定为已登记、通过版本和小米发布者签名校验的 `6.0.0.39`。默认只请求目标目录内相关窗口正常关闭。GUI 切换目录时重新核对模式，切换预设时保留离线限制，离线 CLI 需要显式指定 `--dir <版本副本> --files-only`。
- 旧版目录清理改为单独选择。只有 CLI `apply` 显式指定产品根目录、`--cleanup-old-versions` 且 `disk_cleanup` 设为 B2 时才会移出已核验的旧版本。离线副本不迁移同级目录。
- `purge-vault` 默认只预览路径、来源版本和清单。CLI 需使用 `--confirm` 并输入 `PURGE` 才会永久清理。GUI 和 CLI 在执行前复核计划，清理进度逐项记录。
- 状态诊断先确认登录守护任务归属，再按当前进程 PID 和启动时间读取相关日志。更新[安全与隐私说明](SECURITY.md)，说明账号字段的本地处理和恢复限制。

### 修复

- 关闭目标应用窗口时跳过隐藏托盘窗口、附属窗口和无标题窗口，避免管家后台驻留时托盘图标被单独关闭。应用后需完整退出并重新启动管家以加载新文件。
- 兼容重装管家后遗留的 v1.0.3 登录守护。启用时先核对完整任务定义，备份后再迁移。当前安装的同版任务丢失管理记录时可核对后重新登记。遇到不匹配的同名任务，应用和还原操作会在修改文件及后台服务前报告冲突。
- A1、A2、A3 先生成全部目标内容，再提交文件。新备份记录版本、长度和 SHA-256。已有旧版备份时核对补丁重放结果，保留无法确认归属的文件。补齐主文件丢失、外部编辑、清单缺失和跨版本冲突处理。
- 服务和任务记录区分操作结果未知、待删与待重启。重试时核实当前状态。保留 IFEO 既有值和未完成操作的恢复信息，插件重复文件处理先记录意图。
- 协同服务配置及重启支持按步骤重试。依赖查询失败时保留原设置。登录守护和 B2 任务核对已有定义及归属，遇到外部变更保留冲突。

### 验证与构建

- 增加离线文件、状态写入失败、服务恢复和任务冲突回归用例。依赖本机安装和真实样本的测试显式标记为 `ignored`，通过 `--include-ignored` 单独启用。
- 发布工作流固定外部动作的提交 SHA，锁定测试和构建依赖，分离只读构建、构建来源证明和标签发布权限。手动运行只构建。

## [1.0.3] - 2026-12-16

### Added
- **双层局域网互联修复与锁屏登录自愈守护（协同服务排序 + `\BetterMiPC_ContinuityLogonGuard`）**：
  - 与原有 `micont_service` 1060/`DeleteFlag=1` 重建体检整合，在 CLI（`continuity apply|revert`、`apply --lan-continuity-fix`、`status`）与 GUI「2. 后台服务与互联」提供独立开关、快捷控制与实时状态诊断。
  - 将 `micont_service` 及本机**未禁用**的关联协同服务（`dist_service`、`DistributedService`、`handoff_service`）配置为 `delayed-auto` 延迟启动并补齐依赖链；`v2` 状态记录与归属校验用于避免复活 B1/B2 或外部工具已禁用的服务，切预设时先协调旧互联状态，遇到外部修改冲突时保留冲突记录而不强覆盖。
  - 新增 Windows 登录触发自愈守护任务 `\BetterMiPC_ContinuityLogonGuard`（`LogonTrigger` 延迟 15 秒，`S-1-5-18` 内嵌 UTF-16LE `-EncodedCommand`，`Global\BetterMiPC_ContinuityLogonGuard` 互斥锁防重入）：严格按当前 `micont_service` PID 与进程 `StartTime`（容差防 PID 重用误判旧进程日志）只读排查 `micont_service` 卡死在 `account_id=0000` / 超时未登录态，并在停服前二次复核，自动按序重启恢复桌面互联。

### Fixed
- **修复 `repair-micont` 在 `MiService` 已禁用时仍写入失效强依赖的问题**：当检测到 `MiService` 处于 `DISABLED` 或缺失时，`repair-micont` 与双层互联修复均严格禁止写入 `depend= MiService`（若现有配置仍残留对其依赖则自动剥离），并在健康体检中准确提示风险，防止 `micont_service` 下次启动失败。
- **跨版本与旧版保险箱隔离保护**：状态文件记录 `source_version` 并于写前日志（WAL）阶段预先落盘；`preflight_vault_and_state` 与 `preflight_revert` 在终止进程及修改 A1/A2/A3 前执行预检，统一拒绝跨版本及缺少 `source_version` 的旧版/未完成保险箱自动还原，防止覆盖新版本文件或提前回滚旧版本界面。
- **保险箱与插件同名内容冲突保护**：`move_to_vault` 采用独立暂存目录与全字节一致性校验，冲突时不丢弃源文件；`restore_from_vault` 单文件/目录还原与 B1 插件 `.disabled` 禁用/还原在目标已存在且内容不一致时拒绝覆盖并保留双方副本；崩溃 WAL 对账检测到内容冲突时保留原状不覆写。
- **清空保险箱安全性与 GUI 状态一致性**：`purge_vault` 改为先严格解析 `service_prune_state.json` 并校验重解析点后再删除备份目录；保留 `purged_*` 永久清理历史记录且还原后不再误报「已完成全量还原」；GUI 新增清空保险箱二次确认条，确认期间及后台忙碌态锁定目录切换与刷新并快照目标路径；状态文件损坏时 `detect_status` 回退统计磁盘条目而非静默归零。
- **B1 治理与 A2 归属加固**：计划任务 `<Enabled>` 仅检查 `<Settings>` 区块（忽略单个触发器禁用状态）；B1 停服结合阻塞等待与返回码/状态校验，并保留原有自定义 IFEO 调试器；A2 `is_patched`/`revert` 基于自身特征比对 `.orig.bak` 归属以防误覆盖外部修改；`disk_cleanup` 重复执行重扫父目录避免旧版本文件夹遗留。
- **自查纵深状态与交互细节加固**：`continuity` 查询服务配置时交叉校验 `DeleteFlag` 与 SCM `1060`/`1072`（防止未重启注册态或待删态误判为就绪）；`detect_status` 在仍依赖禁用/缺失 `MiService` 时正确标示未就绪并提示风险；`revert_services_before_reapply` 仅重算关联服务基线并保留 `micont_service`，失败前先落盘剩余状态；`ops::revert_all` 严格校验互联状态文件；GUI 补齐预设按钮忙碌锁定并在切换 Tab 操作前清理待确认清空条。

### Changed
- **更新 `v1.0.3` GUI 预览截图并同步全部项目文档**：重新渲染 `docs/images/gui_*.png`（修复体检标题 `●` 字形缺字，展示双层互联自愈控制条与清空保险箱二次确认条），同步修订 `README.md`、`SECURITY.md`、`CONTRIBUTING.md` 与 `DISCLAIMER.md`。

## [1.0.2] - 2026-12-05

### Added
- **新增核心互联服务 `micont_service` 体检与一键修复/优化能力（GUI 体检卡片 + CLI `repair-micont` / `status` 展示）**：
  - 自动检测小米电脑管家 `6.0.0.39` 官方安装 60 秒超时自删 Bug 导致的 `micont_service` 缺失（`1060`）与隐藏待删标记（`DeleteFlag=1`），以及服务禁用/停止状态；
  - 支持一键通过受保护的当前版本 `MiSmartShare\micont_service.exe` 重新注册、配置 `delayed-auto` 延迟启动 + 依赖 `MiService` + 5 秒异常自动重启恢复策略并拉起服务（全程严格不执行任何受保护服务删除操作）。

### Fixed
- **修复未重启连续多次应用 B2 精简导致重启后服务复活并报 `Event 7000` 的 Bug**：`query_service_info` 在 `sc qc` 返回 `1060` 时同步核查 `HKLM\SYSTEM\CurrentControlSet\Services\<svc>` 注册表键，准确识别经 `reg import` 写回但尚未重启加载的 `RegistryOnly` 服务键，在二次应用 B2/B1 时彻底清理或禁用该注册表键，消除重启复活与开机报错。
- **修复 `handoff_service` 真实路径漏移导致每次启动管家自动复活的 Bug**：`dist_handoff` 分组补全 `6.0.0.39` 实际可执行文件 `handoff_svc.exe`（IFEO 与进程清理）及 `MiSmartShare\handoff` 隔离目录（完整保留受保护的 `dist_handoff_sys_sdk.dll`），杜绝 `service_checker.cpp` 反复重新注册 `XiaoMi Handoff Service`。

## [1.0.1] - 2026-12-04

### Added
- **新增首页顶部「电池状态 / 电量进度」整张卡片的隐藏/移除控制（`--home-battery`，标注「台式机适合移除」）**：默认保留以兼容笔记本用户；台式机常显示 `255%` 电量，设为隐藏（A1）或移除（A2 剔除 `sB` 组件及电量订阅）后顶行自动收起，底行「小米互传 + 妙享桌面」对称大卡自动铺满主视觉区（界面可定制项扩展至 13 项）。

### Fixed
- **修复内核驱动 `START_TYPE` 解析失败导致 `netfilter2` 分组报错的问题**：`sc qc` 解析补全内核驱动专用的 `SYSTEM_START`（`system`）与 `BOOT_START`（`boot`）启动类型，并同步扩展服务还原白名单 `validate_safe_start_mode`，避免 B1/B2 处理 `netfilter2` 内核驱动及一键还原时报错或被拦截。
- **增强内核驱动/服务异步停服与卸载状态等待**：B2 执行 `sc stop` 与 `sc delete` 后增加有界轮询等待，减少内核驱动卸载瞬间误判为「重启待删」的概率。

## [1.0.0] - 2026-12-04

### Added
- **独立 Rust 工程与双端入口**：提供原生 Slint 桌面图形界面 (`BetterMiPC_GUI.exe`) 与 clap 命令行工具 (`BetterMiPC_CLI.exe`)，Release 产物内置 Windows UAC `requireAdministrator` 清单。
- **12 处界面元素三态精简（`保留` / `隐藏` / `移除`）**：
  - 主界面（8 项）：右上角「应用商店」「换机助手」、左侧栏「反馈」、首页「换机助手轮播」「垃圾清理」「开机加速」「驱动管理」、首页电池卡片内「性能模式四按钮」。
  - 控制中心浮窗（1 项）：「电池性能模式」整个卡片（WPF BAML 等长改写为 `Visibility="Collapsed"` + `MaxHeight="0.00000"`，并同步将窗口逻辑高度由 `568px` 收紧至 `468px`；移除模式额外注入 6 个 `.NET 8` IL 桩）。
  - 工具页左侧导航（3 项）：「屏幕与显示」「电脑清理」「开机加速」（自动折叠空分组容器并处理默认页回退跳转）。
- **A1 自适应自然排版**：首页剩余卡片按可见数量自动重排（全移除时顶行收紧为全宽电池状态横幅、底行舒展为「小米互传 + 妙享桌面」对称双大卡），原生适配深色/浅色主题。
- **A2 + A3 源码与托管壳裁剪**：精准剔除前端轮询定时器与后端扫描订阅，并注入 `WebViewService::TryStartCheckUpdateAfterMiServicePrivacyAcceptedAsync` IL 桩阻断静默自动更新。
- **B1 逻辑禁用 & B2 物理永久移除**：支持 10 组后台服务、内核驱动（`netfilter2.sys` 等）、计划任务（`\XiaomiPCHostTask`）、动态插件与大体积残留清理。
- **硬编码核心互联白名单与全量还原**：锁定保护妙享桌面 / 小米互传 / 跨端剪贴板及其全部静态导入 DLL；自动生成 `.orig.bak`、`.reg`、`.xml` 与 `_bettermipc_vault` 隔离保险箱，支持模式切换与按记录还原。
