use serde::{Deserialize, Serialize};
use std::path::Path;

/// 单个被圈中界面元素的处理模式：保留 / 隐藏 / 移除。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UiAction {
    #[default]
    Keep,
    /// 隐藏模式：主界面由 A1 外挂 CSS/JS 隐藏并自适应重排；控制中心由 A3 BAML 折叠并收紧高度。
    Hide,
    /// 移除模式：主界面由 A2 从 main.js 源码/路由/轮询移除（配合 A1 重排）+ A3 停掉对应后台订阅；
    /// 控制中心额外由 A3 IL 补丁停掉性能模式初始化与轮询。
    Remove,
}

impl UiAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Hide => "hide",
            Self::Remove => "remove",
        }
    }

    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Hide,
            2 => Self::Remove,
            _ => Self::Keep,
        }
    }

    pub fn to_index(self) -> i32 {
        match self {
            Self::Keep => 0,
            Self::Hide => 1,
            Self::Remove => 2,
        }
    }

    pub fn is_active(self) -> bool {
        !matches!(self, Self::Keep)
    }

    pub fn is_remove(self) -> bool {
        matches!(self, Self::Remove)
    }
}

/// 单个后台服务/插件组的处理模式：保留 / B1 逻辑禁用 / B2 物理永久移除。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ServiceMode {
    #[default]
    Keep,
    /// B1：停止并禁用 Windows 服务/计划任务，IFEO 拦截冗余进程，保留磁盘文件。
    DisableB1,
    /// B2：全组预检并校验 .reg/.xml 备份后永久删除服务与计划任务、移出对应插件/EXE/大体积残留（跳过不可逆的驱动存储卸载）。
    RemoveB2,
}

impl ServiceMode {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::DisableB1,
            2 => Self::RemoveB2,
            _ => Self::Keep,
        }
    }

    pub fn to_index(self) -> i32 {
        match self {
            Self::Keep => 0,
            Self::DisableB1 => 1,
            Self::RemoveB2 => 2,
        }
    }

    pub fn is_active(self) -> bool {
        !matches!(self, Self::Keep)
    }
}

fn default_ui_remove() -> UiAction {
    UiAction::Remove
}

/// 全部 13 处界面元素的独立开关（主界面 9 项 + 工具页 3 项 + 控制中心 1 项）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiConfig {
    /// 图1 右上角「应用商店」按钮
    pub top_app_store: UiAction,
    /// 图1 右上角「换机助手」按钮
    pub top_migrate: UiAction,
    /// 图1 左侧栏「反馈」导航（含自动清除悬空分割线）
    pub nav_feedback: UiAction,
    /// 图1 首页左上「换机助手」轮播卡片
    pub home_banner: UiAction,
    /// 图1 首页中上「垃圾清理 / 正在扫描」卡片
    pub home_cleaner: UiAction,
    /// 图1 首页左下「开机加速」卡片
    pub home_boot_boost: UiAction,
    /// 图1 首页中下「驱动管理」卡片
    pub home_driver: UiAction,
    /// 图1 首页电池卡片内「性能模式」四按钮区（保留电量与进度条并收紧为优雅横幅）
    pub home_perf_mode: UiAction,
    /// 首页顶部「电池状态 / 电量进度」整张卡片（默认保留，台式机常显示 255% 适合移除）
    #[serde(default)]
    pub home_battery: UiAction,
    /// 图2 控制中心浮窗「电池性能模式」卡片（含窗口高度 568→468 自动收紧）
    pub cc_perf_mode: UiAction,
    /// 图3 工具页左侧「屏幕与显示」入口
    #[serde(default = "default_ui_remove")]
    pub tool_display: UiAction,
    /// 图3 工具页左侧「电脑清理」入口
    #[serde(default = "default_ui_remove")]
    pub tool_cleaner: UiAction,
    /// 图3 工具页左侧「开机加速」入口
    #[serde(default = "default_ui_remove")]
    pub tool_boot_boost: UiAction,
}

impl UiConfig {
    pub fn all_keep() -> Self {
        Self {
            top_app_store: UiAction::Keep,
            top_migrate: UiAction::Keep,
            nav_feedback: UiAction::Keep,
            home_banner: UiAction::Keep,
            home_cleaner: UiAction::Keep,
            home_boot_boost: UiAction::Keep,
            home_driver: UiAction::Keep,
            home_perf_mode: UiAction::Keep,
            home_battery: UiAction::Keep,
            cc_perf_mode: UiAction::Keep,
            tool_display: UiAction::Keep,
            tool_cleaner: UiAction::Keep,
            tool_boot_boost: UiAction::Keep,
        }
    }

    pub fn all_hide() -> Self {
        Self {
            top_app_store: UiAction::Hide,
            top_migrate: UiAction::Hide,
            nav_feedback: UiAction::Hide,
            home_banner: UiAction::Hide,
            home_cleaner: UiAction::Hide,
            home_boot_boost: UiAction::Hide,
            home_driver: UiAction::Hide,
            home_perf_mode: UiAction::Hide,
            home_battery: UiAction::Hide,
            cc_perf_mode: UiAction::Hide,
            tool_display: UiAction::Hide,
            tool_cleaner: UiAction::Hide,
            tool_boot_boost: UiAction::Hide,
        }
    }

    pub fn all_remove() -> Self {
        Self {
            top_app_store: UiAction::Remove,
            top_migrate: UiAction::Remove,
            nav_feedback: UiAction::Remove,
            home_banner: UiAction::Remove,
            home_cleaner: UiAction::Remove,
            home_boot_boost: UiAction::Remove,
            home_driver: UiAction::Remove,
            home_perf_mode: UiAction::Remove,
            home_battery: UiAction::Remove,
            cc_perf_mode: UiAction::Remove,
            tool_display: UiAction::Remove,
            tool_cleaner: UiAction::Remove,
            tool_boot_boost: UiAction::Remove,
        }
    }

    /// 通用推荐隐藏（默认保留首页电池状态卡片以兼容笔记本；台式机可单独设为隐藏或移除）
    pub fn recommended_hide() -> Self {
        let mut cfg = Self::all_hide();
        cfg.home_battery = UiAction::Keep;
        cfg
    }

    /// 通用推荐移除（默认保留首页电池状态卡片以兼容笔记本；台式机可单独设为移除）
    pub fn recommended_remove() -> Self {
        let mut cfg = Self::all_remove();
        cfg.home_battery = UiAction::Keep;
        cfg
    }

    pub fn any_web_active(&self) -> bool {
        self.top_app_store.is_active()
            || self.top_migrate.is_active()
            || self.nav_feedback.is_active()
            || self.home_banner.is_active()
            || self.home_cleaner.is_active()
            || self.home_boot_boost.is_active()
            || self.home_driver.is_active()
            || self.home_perf_mode.is_active()
            || self.home_battery.is_active()
            || self.tool_display.is_active()
            || self.tool_cleaner.is_active()
            || self.tool_boot_boost.is_active()
    }

    pub fn any_web_remove(&self) -> bool {
        self.top_app_store.is_remove()
            || self.top_migrate.is_remove()
            || self.nav_feedback.is_remove()
            || self.home_banner.is_remove()
            || self.home_cleaner.is_remove()
            || self.home_boot_boost.is_remove()
            || self.home_driver.is_remove()
            || self.home_perf_mode.is_remove()
            || self.home_battery.is_remove()
            || self.tool_display.is_remove()
            || self.tool_cleaner.is_remove()
            || self.tool_boot_boost.is_remove()
    }
}

/// 后台服务、插件与残留清理分组配置（妙享桌面 / 小米互传 / 跨端剪贴板受硬编码白名单保护）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceConfig {
    /// 垃圾清理 + 开机加速插件（Plugins\PluginJunkCleaner / CleanerEngine / PluginSystemBoost / bootacc）
    pub cleaner_boost: ServiceMode,
    /// 网络防护内核驱动与插件（netfilter2 服务/驱动 + PluginNetProtect.dll）
    pub net_protect: ServiceMode,
    /// 小米应用商店 + 腾讯应用宝 + 换机助手模块（XaAppStore / PcyybAssistant / AndrowsInstaller / MiMigrateCSharp）
    pub app_store_bundle: ServiceMode,
    /// 辅助修复/检测插件与开机计划任务（\XiaomiPCHostTask + PluginAppRepair / AppRecovery / CheckExplorer / ECLog）
    pub aux_plugins_task: ServiceMode,
    /// 音频流转 / 妙播服务（MiPlayCastService / MAFSvr / MiPCAudio）
    pub audio_cast: ServiceMode,
    /// 跨设备虚拟相机与远程串流（MiDistributedCameraBroker / mistreamservice）
    pub camera_stream: ServiceMode,
    /// 应用接力与分布式文件虚拟盘/SMB（handoff_service / dist_service / DistributedService / SambaServer）
    pub dist_handoff: ServiceMode,
    /// 桌面快捷键/亮度音量 OSD 提示（OSDLauncher / OSDUtility）
    pub osd: ServiceMode,
    /// 防复活与去干扰（A3 禁自动更新 + 屏蔽 FixServiceTool 自检 + 禁磁盘低空间弹窗）
    pub anti_resurrect: ServiceMode,
    /// 磁盘大体积安装包残留与旧版本目录清理（MiService2_Setup 271MB + runtime 59MB ，旧版本目录需另行授权）
    pub disk_cleanup: ServiceMode,
}

impl ServiceConfig {
    pub fn all_keep() -> Self {
        Self {
            cleaner_boost: ServiceMode::Keep,
            net_protect: ServiceMode::Keep,
            app_store_bundle: ServiceMode::Keep,
            aux_plugins_task: ServiceMode::Keep,
            audio_cast: ServiceMode::Keep,
            camera_stream: ServiceMode::Keep,
            dist_handoff: ServiceMode::Keep,
            osd: ServiceMode::Keep,
            anti_resurrect: ServiceMode::Keep,
            disk_cleanup: ServiceMode::Keep,
        }
    }

    pub fn conservative_b1() -> Self {
        Self {
            cleaner_boost: ServiceMode::DisableB1,
            net_protect: ServiceMode::DisableB1,
            app_store_bundle: ServiceMode::DisableB1,
            aux_plugins_task: ServiceMode::DisableB1,
            audio_cast: ServiceMode::DisableB1,
            camera_stream: ServiceMode::DisableB1,
            dist_handoff: ServiceMode::DisableB1,
            osd: ServiceMode::RemoveB2,
            anti_resurrect: ServiceMode::DisableB1,
            disk_cleanup: ServiceMode::Keep,
        }
    }

    pub fn recommended_b2() -> Self {
        Self {
            cleaner_boost: ServiceMode::RemoveB2,
            net_protect: ServiceMode::RemoveB2,
            app_store_bundle: ServiceMode::RemoveB2,
            aux_plugins_task: ServiceMode::RemoveB2,
            audio_cast: ServiceMode::RemoveB2,
            camera_stream: ServiceMode::RemoveB2,
            dist_handoff: ServiceMode::RemoveB2,
            osd: ServiceMode::RemoveB2,
            anti_resurrect: ServiceMode::RemoveB2,
            disk_cleanup: ServiceMode::RemoveB2,
        }
    }

    pub fn has_b2_win_services(&self) -> bool {
        self.net_protect == ServiceMode::RemoveB2
            || self.audio_cast == ServiceMode::RemoveB2
            || self.dist_handoff == ServiceMode::RemoveB2
    }
}

/// 后台优化独立开关（均默认 false = 保持原状；不静默改动原有预设与旧 JSON）。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundOptConfig {
    /// 禁止目标目录内 `XiaomiPcHost.exe` 后台自启（目标目录文件级隔离，不影响 `XiaomiHost.exe` 与外部同名程序）
    #[serde(default)]
    pub disable_pchost: bool,
    /// 单独停用 `Plugins\PluginGesture.dll`（可恢复，保留 `XiaomiPcHost.exe` 其余功能）
    #[serde(default)]
    pub disable_gesture: bool,
    /// 独立停用/恢复 `MiRemoteDeskService` 远程桌面服务（不卸载，保留原启动类型/运行态/延迟设置）
    #[serde(default)]
    pub disable_remote_desk: bool,
    /// 独立停用/恢复小米 `AIService` 服务（不卸载，保留原启动类型/运行态/延迟设置，含 `AIBroker.exe` 行为告知）
    #[serde(default)]
    pub disable_ai_service: bool,
    /// OSD 静默等待模式（仅本机 6.0.2.47：先备份再关闭当前用户 OsdSwitch/OsdCapsLock/OsdNumLock 提示，并配合 svc-osd=keep 恢复原厂 OSD 以减少缺失轮询；单独保留 OSD 时绝不自动改写用户注册表）
    #[serde(default)]
    pub osd_quiet: bool,
}

impl BackgroundOptConfig {
    pub fn all_keep() -> Self {
        Self::default()
    }

    pub fn active_count(&self) -> usize {
        usize::from(self.disable_pchost)
            + usize::from(self.disable_gesture)
            + usize::from(self.disable_remote_desk)
            + usize::from(self.disable_ai_service)
            + usize::from(self.osd_quiet)
    }

    pub fn any_active(&self) -> bool {
        self.active_count() > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimmerConfig {
    pub ui: UiConfig,
    pub services: ServiceConfig,
    /// 后台优化独立开关（旧 JSON 缺失时默认全部 false = 保留）
    #[serde(default)]
    pub background_opt: BackgroundOptConfig,
    /// 局域网互联修复（micont_service 延迟启动依赖 + 登录桌面自检守护任务）
    #[serde(default)]
    pub lan_continuity_fix: bool,
    /// 是否跳过真实系统的 sc/schtasks/注册表操作（用于离线目录沙盒测试）
    #[serde(default)]
    pub files_only: bool,
}

impl Default for SlimmerConfig {
    fn default() -> Self {
        Self::recommended_remove()
    }
}

impl SlimmerConfig {
    /// 推荐方案：默认移除 12 处通用冗余界面（保留首页电池卡，台式机可按需移除），
    /// 不需要的后台服务/插件执行 B2 永久移除，严格保留妙享桌面/小米互传/跨端剪贴板。
    pub fn recommended_remove() -> Self {
        Self {
            ui: UiConfig::recommended_remove(),
            services: ServiceConfig::recommended_b2(),
            background_opt: BackgroundOptConfig::all_keep(),
            lan_continuity_fix: true,
            files_only: false,
        }
    }

    /// 保守方案：隐藏 12 处通用界面，后台组以 B1 为主。OSD 默认 B2，连同工具页设置一起移除。
    pub fn conservative_hide() -> Self {
        Self {
            ui: UiConfig::recommended_hide(),
            services: ServiceConfig::conservative_b1(),
            background_opt: BackgroundOptConfig::all_keep(),
            lan_continuity_fix: true,
            files_only: false,
        }
    }

    /// 全部保留（等同还原）
    pub fn all_keep() -> Self {
        Self {
            ui: UiConfig::all_keep(),
            services: ServiceConfig::all_keep(),
            background_opt: BackgroundOptConfig::all_keep(),
            lan_continuity_fix: false,
            files_only: false,
        }
    }

    pub fn load_from_file(path: &Path) -> anyhow::Result<Self> {
        crate::infra::backup::ensure_no_reparse_point(path)?;
        let raw = std::fs::read_to_string(path)?;
        let clean = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        Ok(serde_json::from_str(clean)?)
    }

    pub fn save_to_file(&self, path: &Path) -> anyhow::Result<()> {
        let raw = serde_json::to_string_pretty(self)?;
        crate::infra::backup::write_file_atomic(path, raw.as_bytes())?;
        Ok(())
    }
}

/// 绝对保护白名单说明（供 UI 展示与运行时双重防呆校验）。
pub const PROTECTED_SERVICES: &[&str] = &[
    "MiService",
    "micont_service",
    "XiaomiService",
    "MiDeviceService",
];

pub const PROTECTED_RELATIVE_FILES: &[&str] = &[
    "XiaomiPCManager.exe",
    "XiaomiPCManager.dll",
    "XiaomiHost.exe",
    "XiaomiClipboard.exe",
    "XiaomiClipboard.dll",
    r"MiSmartShare\MiSmartShareHost.exe",
    r"MiSmartShare\MiSmartShareDevice.exe",
    r"MiSmartShare\MiScreenShare.exe",
    r"MiSmartShare\MiDropTransfer.dll",
    r"MiSmartShare\MiDropShellExt.dll",
    r"MiSmartShare\micont_service.exe",
    r"MiSmartShare\micont_rtm.dll",
    r"MiSmartShare\MiSmartShareDLL.dll",
    r"MiSmartShare\MiSmartShareClrWrapper.dll",
    r"MiSmartShare\MiSSO.dll",
    r"MiSmartShare\OneTrackDll.dll",
    r"MiSmartShare\MiEventTrack.dll",
    r"MiSmartShare\Update.dll",
    r"MiSmartShare\MiPlayPCAudioDll.dll",
    r"MiSmartShare\MiDistributedCamera.dll",
    r"MiSmartShare\MiDistributedFileServer.dll",
    r"MiSmartShare\MiDistributedAudio.dll",
    r"MiSmartShare\dist_handoff_sys_sdk.dll",
    r"MiSmartShare\dist_data_sdk.dll",
    r"MiSmartShare\lyra_dist_srv_sdk.dll",
    r"MiSmartShare\dist_hw_srv_sdk.dll",
];

pub fn is_protected_service(name: &str) -> bool {
    PROTECTED_SERVICES
        .iter()
        .any(|s| s.eq_ignore_ascii_case(name))
}

pub fn is_protected_rel_path(rel: &str) -> bool {
    let norm = rel.replace('/', "\\");
    PROTECTED_RELATIVE_FILES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(&norm))
}
