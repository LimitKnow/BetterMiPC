# Changelog

All notable changes to **BetterMiPC** will be documented in this file.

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
- **硬编码核心互联白名单与全量还原**：锁定保护妙享桌面 / 小米互传 / 跨端剪贴板及其全部静态导入 DLL；自动生成 `.orig.bak`、`.reg`、`.xml` 与 `_bettermipc_vault` 隔离保险箱，支持任意模式切换与一键完整还原。
