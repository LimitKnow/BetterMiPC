# Changelog

All notable changes to **BetterMiPC** will be documented in this file.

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
