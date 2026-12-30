//! 平台无关的运行时复查与 WebView2 工作集回收核心逻辑。
//!
//! 所有 Windows 系统交互均通过 `RuntimeOs` 与 `ProcessHandle` 抽象注入，
//! 使路径核验、父子链与 PID 复用防线、可见窗口门禁、歧义阻断、分组汇总及日志解析
//! 均可在本机夹具测试中完整覆盖，无需触碰真实进程或系统设置。

use super::osd_log::{
    LocalTimestamp, OsdLogFreshness, OsdLogStatus, OsdMonitorLatestSignal, format_relative_age,
};
use crate::config::{ServiceConfig, ServiceMode, SlimmerConfig};
use crate::infra::process::NEVER_KILL_PROCESSES;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

/// 保留核心服务清单（只读核查，严禁修改或终止）。
pub(super) const CORE_SERVICES: &[(&str, &str)] = &[
    ("MiService", "小米基础核心服务"),
    ("MiDeviceService", "小米设备核心服务"),
    ("XiaomiService", "小米电脑管家核心服务"),
    ("micont_service", "小米互联核心服务 (Continuity)"),
];

/// 可选/精简目标组件对应的 `ServiceConfig` 策略分组键。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PolicyGroupKey {
    NetProtect,
    AppStoreBundle,
    AuxPluginsTask,
    AudioCast,
    CameraStream,
    DistHandoff,
    Osd,
    AntiResurrect,
}

impl PolicyGroupKey {
    pub(super) fn mode_in(self, cfg: &ServiceConfig) -> ServiceMode {
        match self {
            Self::NetProtect => cfg.net_protect,
            Self::AppStoreBundle => cfg.app_store_bundle,
            Self::AuxPluginsTask => cfg.aux_plugins_task,
            Self::AudioCast => cfg.audio_cast,
            Self::CameraStream => cfg.camera_stream,
            Self::DistHandoff => cfg.dist_handoff,
            Self::Osd => cfg.osd,
            Self::AntiResurrect => cfg.anti_resurrect,
        }
    }
}

/// 单个可选组件对照已应用策略后的预期结论（避免未提权或刻意保留时误报“复活”）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PolicyExpectation {
    /// 已核实策略要求禁用或移除（B1 / B2、独立开关或保险箱明确登记停用）。
    ShouldBeStopped(String),
    /// 已核实策略显式设为保留（Keep，属正常策略）。
    IntentionallyKept,
    /// 已核实策略允许该组件继续运行并附带具体说明（如 `aux_plugins_task=B2` 且 `disable_pchost=false` 时仅移除了任务与插件，宿主仍可运行）。
    AllowedWithNote(&'static str),
    /// 无法对照已应用策略（未提权受保护保险箱不可读，或尚未保存策略配置）。
    UnknownOrUnconfigured(&'static str),
}

/// BetterMiPC B1/B2 可选/精简目标服务清单（对照实际策略区分应停用、按策略保留与待核实）。
pub(super) const TARGET_RESURRECT_SERVICES: &[(&str, &str, PolicyGroupKey)] = &[
    ("netfilter2", "网络防护内核驱动", PolicyGroupKey::NetProtect),
    (
        "MiPlayCastService",
        "音频流转 / 妙播服务",
        PolicyGroupKey::AudioCast,
    ),
    ("MAFSvr", "妙播音频框架服务", PolicyGroupKey::AudioCast),
    (
        "handoff_service",
        "应用接力服务",
        PolicyGroupKey::DistHandoff,
    ),
    (
        "dist_service",
        "分布式文件服务",
        PolicyGroupKey::DistHandoff,
    ),
    (
        "DistributedService",
        "分布式协作服务",
        PolicyGroupKey::DistHandoff,
    ),
];

/// 核心互联与主程序进程清单（严禁纳入回收或终止）。
pub(super) const CORE_CONTINUITY_EXES: &[&str] = &[
    "XiaomiPCManager.exe",
    "XiaomiService.exe",
    "XiaomiHost.exe",
    "XiaomiClipboard.exe",
    "micont_service.exe",
    "MiSmartShareHost.exe",
    "MiSmartShareDevice.exe",
    "MiScreenShare.exe",
];

/// 外部厂商核心服务进程清单。
pub(super) const EXTERNAL_CORE_EXES: &[&str] = &["MiService.exe", "MiDeviceService.exe"];

/// OSD 实际进程名清单。
pub(super) const OSD_EXES: &[&str] = &["OSDLauncher.exe", "OSDUtility.exe"];

/// OSD 在不同版本中的常见相对路径（6.0.0.39 在根目录，6.0.2.47 在 modules\svrc）。
pub(super) const OSD_DISK_REL_PATHS: &[&str] = &[
    "OSDLauncher.exe",
    "OSDUtility.exe",
    r"modules\svrc\OSDLauncher.exe",
    r"modules\svrc\OSDUtility.exe",
];

/// 可选/精简目标进程清单（与 `ServiceConfig` 分组一一对应）。
pub(super) const TARGET_RESURRECT_EXES: &[(&str, &str, PolicyGroupKey)] = &[
    (
        "XiaomiPcHost.exe",
        "插件宿主",
        PolicyGroupKey::AuxPluginsTask,
    ),
    (
        "OSDLauncher.exe",
        "桌面按键 OSD 启动器",
        PolicyGroupKey::Osd,
    ),
    ("OSDUtility.exe", "桌面按键 OSD 工具", PolicyGroupKey::Osd),
    (
        "FixServiceTool.exe",
        "服务自检复活工具",
        PolicyGroupKey::AntiResurrect,
    ),
    (
        "XaAppStore.exe",
        "小米应用商店",
        PolicyGroupKey::AppStoreBundle,
    ),
    (
        "PcyybAssistant.exe",
        "腾讯应用宝助手",
        PolicyGroupKey::AppStoreBundle,
    ),
    (
        "AndrowsInstaller.exe",
        "应用宝安装器",
        PolicyGroupKey::AppStoreBundle,
    ),
    ("MiPCAudio.exe", "音频流转宿主", PolicyGroupKey::AudioCast),
    (
        "MiPlayCastService.exe",
        "妙播服务进程",
        PolicyGroupKey::AudioCast,
    ),
    ("MAFSvr.exe", "妙播音频框架进程", PolicyGroupKey::AudioCast),
    (
        "MiDistributedCameraBroker.exe",
        "跨设备虚拟相机代理",
        PolicyGroupKey::CameraStream,
    ),
    (
        "MiDistributedCameraBroker32.exe",
        "跨设备虚拟相机代理 (x86)",
        PolicyGroupKey::CameraStream,
    ),
    (
        "mistreamservice.exe",
        "远程串流服务进程",
        PolicyGroupKey::CameraStream,
    ),
    (
        "MiSmartShareHandoff.exe",
        "应用接力进程",
        PolicyGroupKey::DistHandoff,
    ),
    (
        "handoff_svc.exe",
        "应用接力服务进程",
        PolicyGroupKey::DistHandoff,
    ),
    (
        "dist_service.exe",
        "分布式文件服务进程",
        PolicyGroupKey::DistHandoff,
    ),
    (
        "DistributedService.exe",
        "分布式协作服务进程",
        PolicyGroupKey::DistHandoff,
    ),
    (
        "distfile.exe",
        "分布式文件代理",
        PolicyGroupKey::DistHandoff,
    ),
    (
        "SambaServer.exe",
        "SMB 共享服务进程",
        PolicyGroupKey::DistHandoff,
    ),
    (
        "MissingDlls.exe",
        "缺失库修复工具",
        PolicyGroupKey::AuxPluginsTask,
    ),
    (
        "MissingDlls_x86.exe",
        "缺失库修复工具 (x86)",
        PolicyGroupKey::AuxPluginsTask,
    ),
];

/// 远程桌面扩展组件进程。
pub(super) const REMOTE_DESK_EXES: &[&str] = &["MiRemoteDeskService.exe", "MiRemoteCapture.exe"];

/// 单独安装的 AI 组件进程。
pub(super) const AI_STANDALONE_EXES: &[&str] = &["AIService.exe", "AIBroker.exe", "MiAIHost.exe"];

pub(super) const WEBVIEW2_EXE: &str = "msedgewebview2.exe";
pub(super) const MAIN_APP_EXE: &str = "XiaomiPCManager.exe";
const MAX_ANCESTRY_DEPTH: usize = 16;

/// 保险箱配置与精简状态的只读可见性（区分无记录、可读策略记录与未提权受保护 DACL）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum VaultInspectSummary {
    Accessible {
        applied_config: Option<SlimmerConfig>,
        has_prune_state: bool,
        vault_item_count: usize,
        /// 保险箱 `service_prune_state.json` 中已明确停用/删除的服务名（小写）。
        pruned_services: BTreeSet<String>,
        /// 保险箱 `service_prune_state.json` 中已明确 IFEO 拦截的进程名（小写）。
        pruned_exes: BTreeSet<String>,
    },
    /// 受保护保险箱 DACL 仅允许 SYSTEM/Administrators 读取，当前未提权不可读。
    AccessDeniedUnElevated,
}

impl VaultInspectSummary {
    pub(super) fn service_policy(
        &self,
        svc_name: &str,
        group: PolicyGroupKey,
    ) -> PolicyExpectation {
        match self {
            Self::AccessDeniedUnElevated => {
                PolicyExpectation::UnknownOrUnconfigured("未提权，无法读取保险箱已应用策略")
            }
            Self::Accessible {
                applied_config,
                pruned_services,
                ..
            } => {
                if let Some(cfg) = applied_config {
                    match group.mode_in(&cfg.services) {
                        ServiceMode::Keep => PolicyExpectation::IntentionallyKept,
                        ServiceMode::DisableB1 => {
                            PolicyExpectation::ShouldBeStopped("B1 逻辑禁用".to_string())
                        }
                        ServiceMode::RemoveB2 => {
                            PolicyExpectation::ShouldBeStopped("B2 物理移除".to_string())
                        }
                    }
                } else if pruned_services.contains(&svc_name.to_ascii_lowercase()) {
                    PolicyExpectation::ShouldBeStopped("保险箱已登记停用/删除".to_string())
                } else {
                    PolicyExpectation::UnknownOrUnconfigured("未检测到已应用策略配置")
                }
            }
        }
    }

    pub(super) fn exe_policy(&self, exe_name: &str, group: PolicyGroupKey) -> PolicyExpectation {
        match self {
            Self::AccessDeniedUnElevated => {
                PolicyExpectation::UnknownOrUnconfigured("未提权，无法读取保险箱已应用策略")
            }
            Self::Accessible {
                applied_config,
                pruned_exes,
                ..
            } => {
                // `XiaomiPcHost.exe` 独立策略判定：
                // `aux_plugins_task` 分组仅 B1 拦截宿主，B2 仅删除开机计划任务与其他插件，
                // 因此绝不能单凭 `aux_plugins_task=B2` 判定用户要求停用宿主。
                if exe_name.eq_ignore_ascii_case("XiaomiPcHost.exe") {
                    if applied_config
                        .as_ref()
                        .is_some_and(|c| c.background_opt.disable_pchost)
                    {
                        return PolicyExpectation::ShouldBeStopped(
                            "后台优化 background_opt.disable_pchost=true（禁止插件宿主自启）"
                                .to_string(),
                        );
                    }
                    if applied_config
                        .as_ref()
                        .is_some_and(|cfg| cfg.services.aux_plugins_task == ServiceMode::DisableB1)
                    {
                        return PolicyExpectation::ShouldBeStopped(
                            "旧 aux_plugins_task=B1（逻辑禁用并拦截宿主）".to_string(),
                        );
                    }
                    if pruned_exes.contains("xiaomipchost.exe") {
                        return PolicyExpectation::ShouldBeStopped(
                            "保险箱已登记旧 IFEO 进程拦截 (XiaomiPcHost.exe)".to_string(),
                        );
                    }
                    return match applied_config.as_ref().map(|c| c.services.aux_plugins_task) {
                        Some(ServiceMode::RemoveB2) => PolicyExpectation::AllowedWithNote(
                            "aux_plugins_task=B2 且 disable_pchost=false：仅移除了开机计划任务与其他插件，未要求停用宿主，宿主仍可运行",
                        ),
                        Some(ServiceMode::Keep) => PolicyExpectation::IntentionallyKept,
                        Some(ServiceMode::DisableB1) => unreachable!(),
                        None => PolicyExpectation::UnknownOrUnconfigured("未检测到已应用策略配置"),
                    };
                }

                if let Some(cfg) = applied_config {
                    match group.mode_in(&cfg.services) {
                        ServiceMode::Keep => PolicyExpectation::IntentionallyKept,
                        ServiceMode::DisableB1 => {
                            PolicyExpectation::ShouldBeStopped("B1 逻辑禁用".to_string())
                        }
                        ServiceMode::RemoveB2 => {
                            PolicyExpectation::ShouldBeStopped("B2 物理移除".to_string())
                        }
                    }
                } else if pruned_exes.contains(&exe_name.to_ascii_lowercase()) {
                    PolicyExpectation::ShouldBeStopped("保险箱已登记进程拦截".to_string())
                } else {
                    PolicyExpectation::UnknownOrUnconfigured("未检测到已应用策略配置")
                }
            }
        }
    }

    pub(super) fn osd_policy(&self) -> PolicyExpectation {
        self.exe_policy("OSDLauncher.exe", PolicyGroupKey::Osd)
    }
}

/// 已通过入口核验的本机登记目标目录信息。
#[derive(Debug, Clone)]
pub(super) struct RegisteredTarget {
    pub canonical_dir: PathBuf,
    pub display_dir: String,
    pub install_root: Option<PathBuf>,
    pub display_root: Option<String>,
    pub version: String,
    pub vault: VaultInspectSummary,
    pub is_elevated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PathState {
    Known(PathBuf),
    AccessDenied,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum MemoryMetricKind {
    /// `NtQuerySystemInformation(SystemProcessInformation).WorkingSetPrivateSize`。
    NtPrivateWorkingSet,
    /// `GetProcessMemoryInfo.WorkingSetSize`（总工作集回退口径，含共享页）。
    WorkingSetTotalFallback,
    /// 无法获取内存指标。
    #[default]
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct MemoryStats {
    pub private_working_set_bytes: Option<u64>,
    pub working_set_bytes: Option<u64>,
    pub private_commit_bytes: Option<u64>,
    pub source: MemoryMetricKind,
}

impl MemoryStats {
    pub(super) fn from_nt_private_ws(
        private_ws: u64,
        working_set: u64,
        private_commit: u64,
    ) -> Self {
        Self {
            private_working_set_bytes: Some(private_ws),
            working_set_bytes: Some(working_set),
            private_commit_bytes: Some(private_commit),
            source: MemoryMetricKind::NtPrivateWorkingSet,
        }
    }

    pub(super) fn from_working_set_fallback(working_set: u64, private_commit: Option<u64>) -> Self {
        Self {
            private_working_set_bytes: None,
            working_set_bytes: Some(working_set),
            private_commit_bytes: private_commit,
            source: MemoryMetricKind::WorkingSetTotalFallback,
        }
    }

    pub(super) fn format_inline(&self) -> String {
        match self.source {
            MemoryMetricKind::NtPrivateWorkingSet => {
                if let Some(pws) = self.private_working_set_bytes {
                    format!("私有工作集 {}", format_bytes(pws))
                } else {
                    "私有工作集 未知".to_string()
                }
            }
            MemoryMetricKind::WorkingSetTotalFallback => {
                if let Some(ws) = self.working_set_bytes {
                    format!("私有工作集 未知（总工作集 {}）", format_bytes(ws))
                } else {
                    "私有工作集 未知".to_string()
                }
            }
            MemoryMetricKind::Unavailable => "私有工作集 未知".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub session_id: Option<u32>,
    /// Windows FILETIME（自 1601-01-01 UTC 起 100ns 计数），用于身份唯一性与 PID 复用防护。
    pub create_time_100ns: Option<u64>,
    pub exe_path: PathState,
    pub memory: MemoryStats,
}

#[derive(Debug, Clone)]
pub(super) struct ProcessSnapshot {
    pub processes: Vec<ProcessEntry>,
    pub metric_note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ServiceRunState {
    Running,
    StartPending,
    StopPending,
    Stopped,
    Paused,
    Other(u32),
}

impl ServiceRunState {
    pub(super) fn label_cn(self) -> &'static str {
        match self {
            Self::Running => "运行中 (RUNNING)",
            Self::StartPending => "启动挂起 (START_PENDING)",
            Self::StopPending => "停止中 (STOP_PENDING)",
            Self::Stopped => "已停止 (STOPPED)",
            Self::Paused => "已暂停 (PAUSED)",
            Self::Other(_) => "其他状态",
        }
    }

    pub(super) fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::StartPending)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ServiceQueryState {
    Installed {
        state: ServiceRunState,
        start_mode: String,
        pid: Option<u32>,
        image_path: Option<PathBuf>,
        marked_for_delete: bool,
    },
    NotInstalled,
    RegistryOnlyPendingReboot {
        start_mode: String,
        image_path: Option<PathBuf>,
    },
    OrphanPendingDelete {
        image_path: Option<PathBuf>,
    },
    AccessDenied(String),
    QueryError(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ServiceSnapshot {
    pub name: String,
    pub query: ServiceQueryState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WindowSnapshot {
    pub pid: u32,
    pub is_visible: bool,
    pub is_iconic: bool,
    pub has_owner: bool,
    pub is_tool_window: bool,
    pub ex_style: u32,
    pub class_name: String,
    pub title_len: usize,
    pub rect_wh: Option<(i32, i32)>,
}

pub(super) const WS_EX_APPWINDOW: u32 = 0x0004_0000;
pub(super) const MAIN_WINDOW_CLASS_PREFIX: &str = "HwndWrapper[XiaomiPCManager";
pub(super) const MAIN_WINDOW_MIN_WIDTH: i32 = 600;
pub(super) const MAIN_WINDOW_MIN_HEIGHT: i32 = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct WindowVisibilitySummary {
    /// 是否存在真正出现过的管家主窗口（用于武装“显示 -> 稳定隐藏”状态转换）。
    pub has_arming_main: bool,
    /// 是否存在任何阻断回收的可见窗口（主窗、最小化窗、控制中心/可见浮窗、可见辅助弹窗等）。
    pub has_blocking_visible: bool,
    pub blocking_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TrimOsError {
    AccessDenied(u32),
    ProcessExited,
    OsError(u32, String),
}

impl TrimOsError {
    pub(super) fn describe(&self) -> String {
        match self {
            Self::AccessDenied(code) => format!("权限不足 (Win32 error {code})"),
            Self::ProcessExited => "进程已退出".to_string(),
            Self::OsError(code, msg) => format!("{msg} (Win32 error {code})"),
        }
    }
}

/// 绑定到已打开进程句柄的二次核实与工作集回收原语。
pub(super) trait ProcessHandle {
    fn is_alive(&self) -> Result<bool, TrimOsError>;
    fn query_create_time_100ns(&self) -> Result<u64, TrimOsError>;
    fn query_image_path(&self) -> Result<PathBuf, TrimOsError>;
    fn query_parent_pid(&self) -> Result<u32, TrimOsError>;
    fn query_session_id(&self) -> Result<u32, TrimOsError>;
    fn query_memory(&self) -> MemoryStats;
    fn empty_working_set(&self) -> Result<(), TrimOsError>;
}

/// 运行时检查与回收依赖的系统查询接口。
pub(super) trait RuntimeOs {
    fn now_local(&self) -> LocalTimestamp;
    fn current_session_id(&self) -> Result<u32>;
    fn snapshot_processes(&self) -> Result<ProcessSnapshot>;
    fn query_service(&self, name: &str) -> ServiceSnapshot;
    /// 枚举当前桌面上属于指定 PID 集合的顶层窗口；若枚举失败必须返回 `Err`（严禁伪装为空）。
    fn list_top_level_windows(&self, pids: &[u32]) -> Result<Vec<WindowSnapshot>>;
    fn inspect_osd_log(
        &self,
        now_local: LocalTimestamp,
        mi_device_service_start: Option<LocalTimestamp>,
    ) -> OsdLogStatus;
    fn filetime_to_local(&self, filetime_100ns: u64) -> Option<LocalTimestamp>;
    fn check_disk_presence(&self, dir: &Path, rel_paths: &[&str]) -> Vec<String>;
    fn open_process_for_query(&self, pid: u32) -> Result<Box<dyn ProcessHandle>, TrimOsError>;
    fn open_process_for_trim(&self, pid: u32) -> Result<Box<dyn ProcessHandle>, TrimOsError>;
}

/// 将 Windows 路径标准化为不带 `\\?\`、使用 `\` 分隔、去除尾部多余斜杠的形式。
pub(super) fn normalize_win_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    let mut norm = stripped.replace('/', "\\");
    while norm.len() > 3 && norm.ends_with('\\') {
        norm.pop();
    }
    norm
}

/// 输出脱敏后的展示路径：隐藏用户目录中的个人账户名，保留程序/系统目录路径。
pub(super) fn sanitize_display_path(path: &Path) -> String {
    let norm = normalize_win_path(path);
    let parts: Vec<&str> = norm.split('\\').collect();
    let mut out = Vec::with_capacity(parts.len());
    let mut idx = 0;
    while idx < parts.len() {
        let seg = parts[idx];
        out.push(seg.to_string());
        if seg.eq_ignore_ascii_case("Users") && idx + 1 < parts.len() {
            let next = parts[idx + 1];
            let keep_public = next.eq_ignore_ascii_case("Public")
                || next.eq_ignore_ascii_case("Default")
                || next.eq_ignore_ascii_case("All Users")
                || next.is_empty();
            if keep_public {
                out.push(next.to_string());
            } else {
                out.push("<USER>".to_string());
            }
            idx += 2;
            continue;
        }
        idx += 1;
    }
    out.join("\\")
}

pub(super) fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    normalize_win_path(a).to_lowercase() == normalize_win_path(b).to_lowercase()
}

pub(super) fn path_is_under_ci(path: &Path, base_dir: &Path) -> bool {
    let p = normalize_win_path(path).to_lowercase();
    let d = normalize_win_path(base_dir).to_lowercase();
    if d.is_empty() {
        return false;
    }
    if p == d {
        return true;
    }
    if d.ends_with('\\') {
        p.starts_with(&d)
    } else {
        p.starts_with(&d) && p.as_bytes().get(d.len()) == Some(&b'\\')
    }
}

/// 从 Windows 服务注册表/SCM 的 `ImagePath`（可能带引号、`\??\`、`\SystemRoot\` 或命令行参数）
/// 安全提取纯可执行文件路径，丢弃全部命令行参数以防泄露敏感参数。
pub(super) fn parse_service_image_path(raw: &str) -> Option<PathBuf> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix(r"\??\") {
        s = rest.trim();
    }
    let extracted = if let Some(after_quote) = s.strip_prefix('"') {
        let end = after_quote.find('"')?;
        after_quote[..end].trim().to_string()
    } else {
        let lower = s.to_ascii_lowercase();
        let mut found_end = None;
        for ext in [".exe", ".sys", ".dll"] {
            let mut search_from = 0;
            while let Some(pos) = lower[search_from..].find(ext) {
                let end = search_from + pos + ext.len();
                let next_ok = lower
                    .as_bytes()
                    .get(end)
                    .is_none_or(|b| b.is_ascii_whitespace());
                if next_ok {
                    found_end = Some(end);
                    break;
                }
                search_from = end;
            }
            if found_end.is_some() {
                break;
            }
        }
        match found_end {
            Some(end) => s[..end].trim().to_string(),
            None => s.split_whitespace().next()?.to_string(),
        }
    };

    if extracted.is_empty() {
        return None;
    }

    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let lower = extracted.to_ascii_lowercase();
    let expanded = if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        format!(
            "{}\\{}",
            sys_root.trim_end_matches('\\'),
            &extracted[extracted.len() - rest.len()..]
        )
    } else if let Some(rest) = lower.strip_prefix(r"%systemroot%\") {
        format!(
            "{}\\{}",
            sys_root.trim_end_matches('\\'),
            &extracted[extracted.len() - rest.len()..]
        )
    } else if lower.starts_with(r"system32\") {
        format!("{}\\{extracted}", sys_root.trim_end_matches('\\'))
    } else {
        extracted
    };

    Some(PathBuf::from(expanded))
}

pub(super) fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub(super) fn format_signed_byte_delta(before: u64, after: u64) -> String {
    if after <= before {
        let freed = before - after;
        if freed == 0 {
            "无变化 (0 B)".to_string()
        } else {
            format!("-{}", format_bytes(freed))
        }
    } else {
        let grew = after - before;
        format!("+{}（回收后即时波动）", format_bytes(grew))
    }
}

pub(super) fn is_core_or_protected_exe_name(name_or_path: &str) -> bool {
    let base = Path::new(name_or_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name_or_path);
    NEVER_KILL_PROCESSES
        .iter()
        .chain(CORE_CONTINUITY_EXES.iter())
        .chain(EXTERNAL_CORE_EXES.iter())
        .chain(REMOTE_DESK_EXES.iter())
        .chain(AI_STANDALONE_EXES.iter())
        .any(|p| p.eq_ignore_ascii_case(base))
}

/// 严格校验 Edge WebView2 镜像路径：必须是 `msedgewebview2.exe`，且位于标准系统级
/// `Program Files[(x86)]\Microsoft\EdgeWebView\Application\` 或已登记管家版本目录内，
/// 拒绝 `..` 目录穿越、任意临时目录伪造路径、独立 Edge (`msedge.exe`) 与任何受保护进程。
pub(super) fn is_legitimate_webview2_path(path: &Path, registered_dir: &Path) -> bool {
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if !file_name.eq_ignore_ascii_case(WEBVIEW2_EXE) {
        return false;
    }
    if is_core_or_protected_exe_name(file_name) {
        return false;
    }
    if path_is_under_ci(path, registered_dir) {
        return true;
    }
    let norm_lower = normalize_win_path(path).to_lowercase();
    let bytes = norm_lower.as_bytes();
    bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && (norm_lower[3..].starts_with(r"program files (x86)\microsoft\edgewebview\application\")
            || norm_lower[3..].starts_with(r"program files\microsoft\edgewebview\application\"))
}

/// 判定某顶层窗口是否构成阻断回收的“可见窗口”。
/// 原则：宁可保守跳过，绝不误判可见主窗/浮窗/最小化窗口为“已隐藏”。
pub(super) fn is_blocking_visible_window(w: &WindowSnapshot) -> bool {
    if !w.is_visible {
        return false;
    }
    if w.is_iconic || w.title_len > 0 {
        return true;
    }
    match w.rect_wh {
        None => true, // 无法读取尺寸，按未知保守阻断
        Some((width, height)) if width > 0 && height > 0 => true,
        // 仅放行 0x0 且无标题、非最小化的工具/附属隐藏辅助窗口
        Some(_) => !(w.is_tool_window || w.has_owner),
    }
}

/// 判定某顶层窗口是否为可“武装”自动回收周期的真实管家主窗口：
/// 仅认非最小化可见、无属主、非工具窗、类名以 `HwndWrapper[XiaomiPCManager` 开头、
/// 尺寸达到主界面门槛（>= 600×400）且具备 `WS_EX_APPWINDOW` 或非空标题的主窗口。
/// 实机常见的 136×39 同类辅助窗、Cicero 与 0×0 窗口以及控制中心浮窗均不会误武装自动回收。
pub(super) fn is_arming_main_window(w: &WindowSnapshot) -> bool {
    if !w.is_visible || w.is_iconic || w.is_tool_window || w.has_owner {
        return false;
    }
    let class_ok = w
        .class_name
        .get(..MAIN_WINDOW_CLASS_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(MAIN_WINDOW_CLASS_PREFIX));
    if !class_ok {
        return false;
    }
    let size_ok = matches!(
        w.rect_wh,
        Some((width, height))
            if width >= MAIN_WINDOW_MIN_WIDTH && height >= MAIN_WINDOW_MIN_HEIGHT
    );
    if !size_ok {
        return false;
    }
    (w.ex_style & WS_EX_APPWINDOW) != 0 || w.title_len > 0
}

pub(super) fn summarize_windows(wins: &[WindowSnapshot]) -> WindowVisibilitySummary {
    let mut summary = WindowVisibilitySummary::default();
    for w in wins {
        if is_arming_main_window(w) {
            summary.has_arming_main = true;
        }
        if is_blocking_visible_window(w) {
            summary.has_blocking_visible = true;
            summary.blocking_count += 1;
        }
    }
    summary
}

/// 进程链节点（用于展示父子链以及二次核实）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChainNode {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub create_time_100ns: u64,
    pub session_id: u32,
    pub exe_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WebView2Ancestry {
    /// 确切归属于当前已登记版本 `XiaomiPCManager.exe` 的完整父子链（从根主程序到目标进程）。
    Confirmed {
        chain: Vec<ChainNode>,
        same_session_as_root: bool,
    },
    /// 检测到父进程创建时间晚于子进程或存在环路（疑似 PID 复用）。
    SuspiciousPidReuse {
        reason: String,
        chain_preview: String,
    },
    /// 属于其他目录的 `XiaomiPCManager.exe`。
    WrongXiaomiInstall { main_pid: u32, main_path: String },
    /// 归属存在歧义（路径权限受限、启动时间不可用或非标准 WebView2 路径）。
    Ambiguous {
        reason: String,
        chain_preview: String,
    },
    /// 孤儿 WebView2（父进程已退出，无法核实归属）。
    Orphan { missing_parent_pid: u32 },
    /// 明确归属于其他应用（如小组件、Teams、其他 Electron/WebView2 应用）。
    OtherApp { root_name: String, root_pid: u32 },
}

/// 沿父进程指针向上追溯 `msedgewebview2.exe` 的真实归属链，并进行逐跳启动时间单调性校验。
pub(super) fn trace_webview2_ancestry(
    proc_entry: &ProcessEntry,
    by_pid: &HashMap<u32, &ProcessEntry>,
    registered_dir: &Path,
) -> WebView2Ancestry {
    let registered_main_exe = registered_dir.join(MAIN_APP_EXE);

    // 1. 先核验叶节点自身时间与路径，避免把路径不可读或伪造路径的进程当成可信候选。
    let Some(leaf_ct) = proc_entry.create_time_100ns.filter(|&ct| ct > 0) else {
        return WebView2Ancestry::Ambiguous {
            reason: "WebView2 启动时间不可用，无法排除 PID 复用".to_string(),
            chain_preview: format!("{}({})", proc_entry.name, proc_entry.pid),
        };
    };
    let Some(leaf_session) = proc_entry.session_id else {
        return WebView2Ancestry::Ambiguous {
            reason: "WebView2 会话 ID 不可用".to_string(),
            chain_preview: format!("{}({})", proc_entry.name, proc_entry.pid),
        };
    };
    let leaf_path = match &proc_entry.exe_path {
        PathState::Known(p) => {
            if !is_legitimate_webview2_path(p, registered_dir) {
                return WebView2Ancestry::Ambiguous {
                    reason: format!(
                        "镜像路径不在标准 Edge WebView2 运行时或当前管家目录内（{}）",
                        sanitize_display_path(p)
                    ),
                    chain_preview: format!("{}({})", proc_entry.name, proc_entry.pid),
                };
            }
            p.clone()
        }
        PathState::AccessDenied => {
            // 若父进程已能确认是其他应用，先区分“其他应用”与“管家歧义”，避免对无关系统/高权应用产生误报。
            if let Some(parent) = by_pid.get(&proc_entry.parent_pid)
                && !parent.name.eq_ignore_ascii_case(MAIN_APP_EXE)
                && !parent.name.eq_ignore_ascii_case(WEBVIEW2_EXE)
            {
                return WebView2Ancestry::OtherApp {
                    root_name: parent.name.clone(),
                    root_pid: parent.pid,
                };
            }
            return WebView2Ancestry::Ambiguous {
                reason: "WebView2 可执行路径拒绝访问，无法核实身份".to_string(),
                chain_preview: format!("{}({})", proc_entry.name, proc_entry.pid),
            };
        }
        PathState::Unavailable => {
            return WebView2Ancestry::Ambiguous {
                reason: "WebView2 可执行路径不可用，无法核实身份".to_string(),
                chain_preview: format!("{}({})", proc_entry.name, proc_entry.pid),
            };
        }
    };

    let mut rev_chain = vec![ChainNode {
        pid: proc_entry.pid,
        parent_pid: proc_entry.parent_pid,
        name: proc_entry.name.clone(),
        create_time_100ns: leaf_ct,
        session_id: leaf_session,
        exe_path: leaf_path,
    }];
    let mut visited = HashSet::new();
    visited.insert(proc_entry.pid);

    let mut cur = proc_entry;
    let mut cur_ct = leaf_ct;

    for _ in 0..MAX_ANCESTRY_DEPTH {
        let ppid = cur.parent_pid;
        if ppid == 0 || ppid == cur.pid {
            return WebView2Ancestry::Orphan {
                missing_parent_pid: ppid,
            };
        }
        if !visited.insert(ppid) {
            return WebView2Ancestry::SuspiciousPidReuse {
                reason: format!("父子进程链出现环路（重复命中 PID={ppid}）"),
                chain_preview: format_rev_chain_preview(&rev_chain),
            };
        }

        let Some(&parent) = by_pid.get(&ppid) else {
            return WebView2Ancestry::Orphan {
                missing_parent_pid: ppid,
            };
        };

        let Some(parent_ct) = parent.create_time_100ns.filter(|&ct| ct > 0) else {
            if !parent.name.eq_ignore_ascii_case(MAIN_APP_EXE)
                && !parent.name.eq_ignore_ascii_case(WEBVIEW2_EXE)
            {
                return WebView2Ancestry::OtherApp {
                    root_name: parent.name.clone(),
                    root_pid: parent.pid,
                };
            }
            return WebView2Ancestry::Ambiguous {
                reason: format!(
                    "父进程 {}({}) 启动时间不可用，无法排除 PID 复用",
                    parent.name, parent.pid
                ),
                chain_preview: format_rev_chain_preview(&rev_chain),
            };
        };

        // PID 复用核心防线：真正的父进程不可能晚于子进程创建！
        if parent_ct > cur_ct {
            let preview = format!(
                "{}({}) [创建时间晚于子进程] -> {}",
                parent.name,
                parent.pid,
                format_rev_chain_preview(&rev_chain)
            );
            return WebView2Ancestry::SuspiciousPidReuse {
                reason: format!(
                    "父进程 {}({}) 启动时间晚于子进程 {}({})，疑似 PID 复用",
                    parent.name, parent.pid, cur.name, cur.pid
                ),
                chain_preview: preview,
            };
        }

        if parent.name.eq_ignore_ascii_case(MAIN_APP_EXE) {
            let Some(parent_session) = parent.session_id else {
                return WebView2Ancestry::Ambiguous {
                    reason: format!("父进程 XiaomiPCManager.exe({}) 会话 ID 不可用", parent.pid),
                    chain_preview: format_rev_chain_preview(&rev_chain),
                };
            };
            match &parent.exe_path {
                PathState::Known(p) if paths_equal_ci(p, &registered_main_exe) => {
                    rev_chain.push(ChainNode {
                        pid: parent.pid,
                        parent_pid: parent.parent_pid,
                        name: parent.name.clone(),
                        create_time_100ns: parent_ct,
                        session_id: parent_session,
                        exe_path: p.clone(),
                    });
                    rev_chain.reverse();
                    let same_session_as_root = rev_chain
                        .iter()
                        .all(|node| node.session_id == parent_session);
                    return WebView2Ancestry::Confirmed {
                        chain: rev_chain,
                        same_session_as_root,
                    };
                }
                PathState::Known(other_path) => {
                    return WebView2Ancestry::WrongXiaomiInstall {
                        main_pid: parent.pid,
                        main_path: sanitize_display_path(other_path),
                    };
                }
                PathState::AccessDenied => {
                    return WebView2Ancestry::Ambiguous {
                        reason: format!(
                            "父进程 XiaomiPCManager.exe({}) 路径拒绝访问，无法核实是否属于已登记目录",
                            parent.pid
                        ),
                        chain_preview: format_rev_chain_preview(&rev_chain),
                    };
                }
                PathState::Unavailable => {
                    return WebView2Ancestry::Ambiguous {
                        reason: format!(
                            "父进程 XiaomiPCManager.exe({}) 路径不可用，无法核实归属",
                            parent.pid
                        ),
                        chain_preview: format_rev_chain_preview(&rev_chain),
                    };
                }
            }
        } else if parent.name.eq_ignore_ascii_case(WEBVIEW2_EXE) {
            let Some(parent_session) = parent.session_id else {
                return WebView2Ancestry::Ambiguous {
                    reason: format!("中间进程 msedgewebview2.exe({}) 会话 ID 不可用", parent.pid),
                    chain_preview: format_rev_chain_preview(&rev_chain),
                };
            };
            let parent_path = match &parent.exe_path {
                PathState::Known(p) if is_legitimate_webview2_path(p, registered_dir) => p.clone(),
                PathState::Known(other) => {
                    return WebView2Ancestry::Ambiguous {
                        reason: format!(
                            "中间进程 msedgewebview2.exe({}) 路径异常（{}）",
                            parent.pid,
                            sanitize_display_path(other)
                        ),
                        chain_preview: format_rev_chain_preview(&rev_chain),
                    };
                }
                PathState::AccessDenied => {
                    return WebView2Ancestry::Ambiguous {
                        reason: format!(
                            "中间进程 msedgewebview2.exe({}) 路径拒绝访问，无法完整核实父子链",
                            parent.pid
                        ),
                        chain_preview: format_rev_chain_preview(&rev_chain),
                    };
                }
                PathState::Unavailable => {
                    return WebView2Ancestry::Ambiguous {
                        reason: format!(
                            "中间进程 msedgewebview2.exe({}) 路径不可用，无法完整核实父子链",
                            parent.pid
                        ),
                        chain_preview: format_rev_chain_preview(&rev_chain),
                    };
                }
            };
            rev_chain.push(ChainNode {
                pid: parent.pid,
                parent_pid: parent.parent_pid,
                name: parent.name.clone(),
                create_time_100ns: parent_ct,
                session_id: parent_session,
                exe_path: parent_path,
            });
            cur = parent;
            cur_ct = parent_ct;
        } else {
            return WebView2Ancestry::OtherApp {
                root_name: parent.name.clone(),
                root_pid: parent.pid,
            };
        }
    }

    WebView2Ancestry::Ambiguous {
        reason: format!("父子链深度超过上限 ({MAX_ANCESTRY_DEPTH})，归属无法确认"),
        chain_preview: format_rev_chain_preview(&rev_chain),
    }
}

fn format_rev_chain_preview(rev_chain: &[ChainNode]) -> String {
    rev_chain
        .iter()
        .rev()
        .map(|n| format!("{}({})", n.name, n.pid))
        .collect::<Vec<_>>()
        .join(" -> ")
}

fn format_chain(chain: &[ChainNode]) -> String {
    chain
        .iter()
        .map(|n| format!("{}({})", n.name, n.pid))
        .collect::<Vec<_>>()
        .join(" -> ")
}

/// 分组汇总统计（严格区分“精确私有工作集已知项”与“未知/回退项”，绝不将未知按 0 混入正常结论）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GroupSummary {
    pub label: &'static str,
    pub process_count: usize,
    pub private_ws_bytes_sum: u64,
    pub private_ws_known_count: usize,
    pub private_ws_unknown_count: usize,
    pub fallback_ws_only_count: usize,
}

impl GroupSummary {
    pub(super) fn new(label: &'static str) -> Self {
        Self {
            label,
            process_count: 0,
            private_ws_bytes_sum: 0,
            private_ws_known_count: 0,
            private_ws_unknown_count: 0,
            fallback_ws_only_count: 0,
        }
    }

    pub(super) fn add(&mut self, mem: &MemoryStats) {
        self.process_count += 1;
        match mem.source {
            MemoryMetricKind::NtPrivateWorkingSet => {
                if let Some(bytes) = mem.private_working_set_bytes {
                    self.private_ws_bytes_sum = self.private_ws_bytes_sum.saturating_add(bytes);
                    self.private_ws_known_count += 1;
                } else {
                    self.private_ws_unknown_count += 1;
                }
            }
            MemoryMetricKind::WorkingSetTotalFallback => {
                self.private_ws_unknown_count += 1;
                self.fallback_ws_only_count += 1;
            }
            MemoryMetricKind::Unavailable => {
                self.private_ws_unknown_count += 1;
            }
        }
    }

    pub(super) fn format_line(&self) -> String {
        if self.process_count == 0 {
            return format!("- {}: 0 个进程", self.label);
        }
        let mem_part = if self.private_ws_unknown_count == 0 {
            format!("私有工作集小计 {}", format_bytes(self.private_ws_bytes_sum))
        } else if self.private_ws_known_count > 0 {
            format!(
                "已读私有工作集小计 {}（{}/{} 项可读，{} 项未知）",
                format_bytes(self.private_ws_bytes_sum),
                self.private_ws_known_count,
                self.process_count,
                self.private_ws_unknown_count
            )
        } else {
            format!(
                "私有工作集未知（{} 项均不可读）",
                self.private_ws_unknown_count
            )
        };
        format!(
            "- {}: {} 个进程 | {mem_part}",
            self.label, self.process_count
        )
    }
}

/// 判定服务/进程路径与已登记版本目录、安装根及独立 AI 目录的归属关系。
pub(super) fn classify_path_ownership(
    path: Option<&Path>,
    target: &RegisteredTarget,
    standalone_hint: Option<&str>,
) -> String {
    let Some(p) = path else {
        return "归属未知（路径不可访问或未登记）".to_string();
    };
    if path_is_under_ci(p, &target.canonical_dir) {
        return format!("归属当前已登记管家版本目录（{}）", target.version);
    }
    if let Some(root) = &target.install_root
        && path_is_under_ci(p, root)
    {
        let other_ver = p
            .strip_prefix(root)
            .ok()
            .and_then(|rel| rel.components().next())
            .map(|c| c.as_os_str().to_string_lossy().into_owned());
        return match other_ver {
            Some(v) => format!(
                "归属小米电脑管家其他版本目录（{v}，非当前已登记版本 {}）",
                target.version
            ),
            None => "归属小米电脑管家安装根目录（非当前版本子目录）".to_string(),
        };
    }
    let norm_lower = normalize_win_path(p).to_lowercase();
    if norm_lower.contains(r"\mi\aiservice\") {
        return "独立安装组件（位于 MI\\AIService，非小米电脑管家目录）".to_string();
    }
    if norm_lower.contains(r"\timi personal computing\miservice\") {
        return "厂商共享底层组件（Timi Personal Computing\\MiService）".to_string();
    }
    match standalone_hint {
        Some(hint) => format!("外部/独立安装路径（{hint}，不在当前管家目录内）"),
        None => "外部路径（不在当前已登记管家目录内）".to_string(),
    }
}

fn format_parent_relation(
    proc_entry: &ProcessEntry,
    by_pid: &HashMap<u32, &ProcessEntry>,
) -> String {
    if proc_entry.parent_pid == 0 {
        return "父进程: 无 (PID=0)".to_string();
    }
    match by_pid.get(&proc_entry.parent_pid) {
        Some(parent) => {
            let reuse_flag = match (parent.create_time_100ns, proc_entry.create_time_100ns) {
                (Some(pct), Some(cct)) if pct > cct => {
                    " [⚠ 父进程创建时间晚于子进程，疑似 PID 复用]"
                }
                (None, _) | (_, None) => " [启动时间不可用，未完成复用校验]",
                _ => "",
            };
            format!("父进程: {} (PID={}){reuse_flag}", parent.name, parent.pid)
        }
        None => format!("父进程: 已退出 (原 PPID={})", proc_entry.parent_pid),
    }
}

fn format_start_time(os: &dyn RuntimeOs, create_time_100ns: Option<u64>) -> String {
    match create_time_100ns.and_then(|ft| os.filetime_to_local(ft)) {
        Some(ts) => ts.format_ymd_hms(),
        None => "未知".to_string(),
    }
}

fn format_path_state(state: &PathState) -> String {
    match state {
        PathState::Known(p) => sanitize_display_path(p),
        PathState::AccessDenied => "路径不可访问（权限受限）".to_string(),
        PathState::Unavailable => "路径未知".to_string(),
    }
}

fn format_session(session_id: Option<u32>) -> String {
    match session_id {
        Some(s) => format!("S{s}"),
        None => "S?".to_string(),
    }
}

/// 关联服务快照与真实进程，生成单行可读服务状态，并收集未知/异常告警。
fn format_service_line(
    svc: &ServiceSnapshot,
    desc: &str,
    by_pid: &HashMap<u32, &ProcessEntry>,
    target: &RegisteredTarget,
    standalone_hint: Option<&str>,
    unknown_notes: &mut Vec<String>,
) -> String {
    match &svc.query {
        ServiceQueryState::Installed {
            state,
            start_mode,
            pid,
            image_path,
            marked_for_delete,
        } => {
            let del = if *marked_for_delete {
                " | ⚠ 已标记待删 (DeleteFlag=1)"
            } else {
                ""
            };
            let pid_mem = match pid.filter(|&p| p > 0) {
                Some(p) => match by_pid.get(&p) {
                    Some(pe) => format!("PID={p}, {}", pe.memory.format_inline()),
                    None => format!("PID={p}, 进程未在快照中检出"),
                },
                None => "PID=无".to_string(),
            };
            let path_str = match image_path {
                Some(p) => sanitize_display_path(p),
                None => "路径未读取".to_string(),
            };
            let own = classify_path_ownership(image_path.as_deref(), target, standalone_hint);
            format!(
                "- {} ({desc}): {} | 启动类型: {start_mode} | {pid_mem}{del}\n  路径: {path_str} | 归属: {own}",
                svc.name,
                state.label_cn()
            )
        }
        ServiceQueryState::NotInstalled => {
            format!(
                "- {} ({desc}): 未安装 (SCM 1060 且无注册表服务键)",
                svc.name
            )
        }
        ServiceQueryState::RegistryOnlyPendingReboot {
            start_mode,
            image_path,
        } => {
            let path_str = image_path
                .as_deref()
                .map(sanitize_display_path)
                .unwrap_or_else(|| "路径未读取".to_string());
            unknown_notes.push(format!(
                "服务 {} 仅存在注册表键，SCM 尚未加载（待重启）",
                svc.name
            ));
            format!(
                "- {} ({desc}): ⚠ 待重启加载（仅注册表存在，启动类型: {start_mode}）\n  路径: {path_str}",
                svc.name
            )
        }
        ServiceQueryState::OrphanPendingDelete { image_path } => {
            let path_str = image_path
                .as_deref()
                .map(sanitize_display_path)
                .unwrap_or_else(|| "路径未读取".to_string());
            unknown_notes.push(format!("服务 {} 存在孤儿待删键 (DeleteFlag=1)", svc.name));
            format!(
                "- {} ({desc}): ⚠ 孤儿待删状态（SCM=1060 且注册表 DeleteFlag=1）\n  路径: {path_str}",
                svc.name
            )
        }
        ServiceQueryState::AccessDenied(reason) => {
            unknown_notes.push(format!("服务 {} 权限受限，状态未知（{reason}）", svc.name));
            format!(
                "- {} ({desc}): 未知 · 权限受限（{reason}，不可视为正常）",
                svc.name
            )
        }
        ServiceQueryState::QueryError(reason) => {
            unknown_notes.push(format!("服务 {} 查询失败，状态未知（{reason}）", svc.name));
            format!(
                "- {} ({desc}): 未知 · 查询失败（{reason}，不可视为正常）",
                svc.name
            )
        }
    }
}

/// 执行完整的只读运行时进程与服务复查，生成人类可读中文报告（不含敏感字段）。
pub(super) fn run_inspect(target: &RegisteredTarget, os: &dyn RuntimeOs) -> Result<String> {
    let now_local = os.now_local();
    let self_session = os.current_session_id().ok();
    let snap = os.snapshot_processes()?;
    let by_pid: HashMap<u32, &ProcessEntry> = snap.processes.iter().map(|p| (p.pid, p)).collect();
    let registered_main_exe = target.canonical_dir.join(MAIN_APP_EXE);

    let mut unknown_notes: Vec<String> = Vec::new();
    if self_session.is_none() {
        unknown_notes.push("无法获取当前进程的 Windows 会话 ID".to_string());
    }

    // 1. 查询服务（只读）：4 个核心保留服务 + 6 个目标复活服务 + 3 个扩展/独立服务。
    let core_service_snaps: Vec<(&str, &str, ServiceSnapshot)> = CORE_SERVICES
        .iter()
        .map(|&(name, desc)| (name, desc, os.query_service(name)))
        .collect();
    let target_service_snaps: Vec<(&str, &str, PolicyGroupKey, ServiceSnapshot)> =
        TARGET_RESURRECT_SERVICES
            .iter()
            .map(|&(name, desc, group)| (name, desc, group, os.query_service(name)))
            .collect();
    let remote_desk_svc = os.query_service("MiRemoteDeskService");
    let ai_service_svc = os.query_service("AIService");
    let ai_broker_svc = os.query_service("AIBroker");

    // 2. 收集服务已绑定的 PID -> 服务注册路径，便于权限受限时补充进程来源说明（绝不假装进程路径已通过 OpenProcess 核验）。
    let mut service_pid_hints: HashMap<u32, (String, Option<PathBuf>)> = HashMap::new();
    for svc in core_service_snaps
        .iter()
        .map(|(_, _, s)| s)
        .chain(target_service_snaps.iter().map(|(_, _, _, s)| s))
        .chain([&remote_desk_svc, &ai_service_svc, &ai_broker_svc])
    {
        if let ServiceQueryState::Installed {
            pid: Some(pid),
            image_path,
            ..
        } = &svc.query
            && *pid > 0
        {
            service_pid_hints.insert(*pid, (svc.name.clone(), image_path.clone()));
        }
    }

    // 3. 获取 MiDeviceService 当前运行启动时间，用于识别旧 OSD 日志。
    let mi_device_service_start = core_service_snaps
        .iter()
        .find(|(name, _, _)| name.eq_ignore_ascii_case("MiDeviceService"))
        .and_then(|(_, _, svc)| match &svc.query {
            ServiceQueryState::Installed { pid: Some(pid), .. } => by_pid
                .get(pid)
                .and_then(|p| p.create_time_100ns)
                .and_then(|ft| os.filetime_to_local(ft)),
            _ => None,
        })
        .or_else(|| {
            snap.processes
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case("MiDeviceService.exe"))
                .and_then(|p| p.create_time_100ns)
                .and_then(|ft| os.filetime_to_local(ft))
        });

    let osd_log_status = os.inspect_osd_log(now_local, mi_device_service_start);
    let osd_disk_files = os.check_disk_presence(&target.canonical_dir, OSD_DISK_REL_PATHS);

    // 4. 进程分类与分组统计。
    let mut grp_core_app = GroupSummary::new("主程序与核心互联进程");
    let mut grp_webview = GroupSummary::new("管家专属 WebView2 子树");
    let mut grp_resurrect = GroupSummary::new("可选/精简目标组件进程");
    let mut grp_ext_dir = GroupSummary::new("管家扩展组件（含远程桌面/IoT 等）");
    let mut grp_ai_standalone = GroupSummary::new("独立安装 AI 组件（AIService / AIBroker）");
    let mut grp_ext_core_svc = GroupSummary::new("外部核心服务（MiService / MiDeviceService）");

    let mut core_app_procs: Vec<&ProcessEntry> = Vec::new();
    let mut ext_core_procs: Vec<&ProcessEntry> = Vec::new();
    let mut resurrect_procs: Vec<(&ProcessEntry, &str, PolicyGroupKey)> = Vec::new();
    let mut osd_running_procs: Vec<&ProcessEntry> = Vec::new();
    let mut remote_desk_procs: Vec<&ProcessEntry> = Vec::new();
    let mut ai_standalone_procs: Vec<&ProcessEntry> = Vec::new();
    let mut other_in_dir_procs: Vec<&ProcessEntry> = Vec::new();

    let mut confirmed_webviews: Vec<(&ProcessEntry, Vec<ChainNode>, bool)> = Vec::new();
    let mut suspicious_webviews: Vec<(&ProcessEntry, String, String)> = Vec::new();
    let mut ambiguous_webviews: Vec<(&ProcessEntry, String, String)> = Vec::new();
    let mut wrong_dir_webviews: Vec<(&ProcessEntry, u32, String)> = Vec::new();
    let mut orphan_webview_count = 0usize;
    let mut other_app_webview_count = 0usize;

    let mut verified_main_pids: Vec<u32> = Vec::new();
    let mut ambiguous_main_pids: Vec<u32> = Vec::new();
    let mut other_dir_main_procs: Vec<&ProcessEntry> = Vec::new();
    let mut seen_pids: BTreeSet<u32> = BTreeSet::new();

    for p in &snap.processes {
        if p.name.eq_ignore_ascii_case(WEBVIEW2_EXE) {
            match trace_webview2_ancestry(p, &by_pid, &target.canonical_dir) {
                WebView2Ancestry::Confirmed {
                    chain,
                    same_session_as_root,
                } => {
                    grp_webview.add(&p.memory);
                    confirmed_webviews.push((p, chain, same_session_as_root));
                }
                WebView2Ancestry::SuspiciousPidReuse {
                    reason,
                    chain_preview,
                } => {
                    unknown_notes.push(format!("WebView2 (PID={}) 疑似 PID 复用：{reason}", p.pid));
                    suspicious_webviews.push((p, reason, chain_preview));
                }
                WebView2Ancestry::Ambiguous {
                    reason,
                    chain_preview,
                } => {
                    unknown_notes.push(format!("WebView2 (PID={}) 归属存疑：{reason}", p.pid));
                    ambiguous_webviews.push((p, reason, chain_preview));
                }
                WebView2Ancestry::WrongXiaomiInstall {
                    main_pid,
                    main_path,
                } => {
                    wrong_dir_webviews.push((p, main_pid, main_path));
                }
                WebView2Ancestry::Orphan { .. } => {
                    orphan_webview_count += 1;
                }
                WebView2Ancestry::OtherApp { .. } => {
                    other_app_webview_count += 1;
                }
            }
            continue;
        }

        if p.name.eq_ignore_ascii_case(MAIN_APP_EXE) {
            match &p.exe_path {
                PathState::Known(path) if paths_equal_ci(path, &registered_main_exe) => {
                    verified_main_pids.push(p.pid);
                    if seen_pids.insert(p.pid) {
                        grp_core_app.add(&p.memory);
                        core_app_procs.push(p);
                    }
                }
                PathState::Known(_) => {
                    other_dir_main_procs.push(p);
                }
                PathState::AccessDenied | PathState::Unavailable => {
                    ambiguous_main_pids.push(p.pid);
                    unknown_notes.push(format!(
                        "主程序 XiaomiPCManager.exe (PID={}) 路径不可访问，存在归属歧义",
                        p.pid
                    ));
                    if seen_pids.insert(p.pid) {
                        grp_core_app.add(&p.memory);
                        core_app_procs.push(p);
                    }
                }
            }
            continue;
        }

        if CORE_CONTINUITY_EXES
            .iter()
            .any(|name| p.name.eq_ignore_ascii_case(name))
        {
            if seen_pids.insert(p.pid) {
                grp_core_app.add(&p.memory);
                core_app_procs.push(p);
            }
            continue;
        }

        if EXTERNAL_CORE_EXES
            .iter()
            .any(|name| p.name.eq_ignore_ascii_case(name))
        {
            if seen_pids.insert(p.pid) {
                grp_ext_core_svc.add(&p.memory);
                ext_core_procs.push(p);
            }
            continue;
        }

        if let Some(&(_, label, group)) = TARGET_RESURRECT_EXES
            .iter()
            .find(|(name, _, _)| p.name.eq_ignore_ascii_case(name))
        {
            if seen_pids.insert(p.pid) {
                grp_resurrect.add(&p.memory);
                resurrect_procs.push((p, label, group));
                if OSD_EXES.iter().any(|n| p.name.eq_ignore_ascii_case(n)) {
                    osd_running_procs.push(p);
                }
            }
            continue;
        }

        if REMOTE_DESK_EXES
            .iter()
            .any(|name| p.name.eq_ignore_ascii_case(name))
        {
            if seen_pids.insert(p.pid) {
                grp_ext_dir.add(&p.memory);
                remote_desk_procs.push(p);
            }
            continue;
        }

        if AI_STANDALONE_EXES
            .iter()
            .any(|name| p.name.eq_ignore_ascii_case(name))
        {
            if seen_pids.insert(p.pid) {
                grp_ai_standalone.add(&p.memory);
                ai_standalone_procs.push(p);
            }
            continue;
        }

        // 兜底：捕获位于当前已登记版本目录（或安装根）内的其他未列举进程（如 XiaomiIoT / LaunchHelper 等）。
        if let PathState::Known(path) = &p.exe_path
            && (path_is_under_ci(path, &target.canonical_dir)
                || target
                    .install_root
                    .as_deref()
                    .is_some_and(|r| path_is_under_ci(path, r)))
            && seen_pids.insert(p.pid)
        {
            grp_ext_dir.add(&p.memory);
            other_in_dir_procs.push(p);
        }
    }

    // 5. 查询已核实主程序的可见窗口状态（只读，用于展示当前是否满足隐藏态回收前提）。
    let main_window_report: Result<HashMap<u32, usize>, String> = if verified_main_pids.is_empty() {
        Ok(HashMap::new())
    } else {
        match os.list_top_level_windows(&verified_main_pids) {
            Ok(wins) => {
                let mut counts: HashMap<u32, usize> = HashMap::new();
                for w in wins {
                    if is_blocking_visible_window(&w) {
                        *counts.entry(w.pid).or_insert(0) += 1;
                    }
                }
                Ok(counts)
            }
            Err(err) => {
                let msg = format!("{err:#}");
                unknown_notes.push(format!("无法枚举主程序顶层可见窗口（{msg}），窗口状态未知"));
                Err(msg)
            }
        }
    };

    // 按 PID 稳定排序，确保输出清晰且确定。
    core_app_procs.sort_by_key(|p| p.pid);
    ext_core_procs.sort_by_key(|p| p.pid);
    resurrect_procs.sort_by_key(|(p, _, _)| p.pid);
    osd_running_procs.sort_by_key(|p| p.pid);
    remote_desk_procs.sort_by_key(|p| p.pid);
    ai_standalone_procs.sort_by_key(|p| p.pid);
    other_in_dir_procs.sort_by_key(|p| p.pid);
    confirmed_webviews.sort_by_key(|(p, _, _)| p.pid);
    suspicious_webviews.sort_by_key(|(p, _, _)| p.pid);
    ambiguous_webviews.sort_by_key(|(p, _, _)| p.pid);

    // 6. 组装人类可读中文报告。
    let mut lines: Vec<String> = Vec::new();
    lines.push("═══ BetterMiPC 运行时进程与服务复查报告（只读） ═══".to_string());
    lines.push(format!("已登记版本: {}", target.version));
    lines.push(format!("已登记完整路径: {}", target.display_dir));
    if let Some(root) = &target.display_root {
        lines.push(format!("安装根目录: {root}"));
    }
    let patch_record = match &target.vault {
        VaultInspectSummary::Accessible {
            applied_config: Some(_),
            has_prune_state: true,
            vault_item_count,
            ..
        } => format!(
            "存在已应用策略配置与后台精简状态（保险箱记录 {vault_item_count} 项，可对照策略核验）"
        ),
        VaultInspectSummary::Accessible {
            applied_config: Some(_),
            has_prune_state: false,
            ..
        } => "存在已应用策略配置（可对照策略核验），未发现后台精简状态记录".to_string(),
        VaultInspectSummary::Accessible {
            applied_config: None,
            has_prune_state: true,
            vault_item_count,
            ..
        } => format!("存在后台精简状态（保险箱记录 {vault_item_count} 项），无完整已保存策略配置"),
        VaultInspectSummary::Accessible {
            applied_config: None,
            has_prune_state: false,
            ..
        } => "未检测到保险箱策略记录（可能尚未应用、尚未精简或已完整还原）".to_string(),
        VaultInspectSummary::AccessDeniedUnElevated => {
            unknown_notes.push(
                "隔离保险箱已启用管理员受保护 DACL，当前未提权无法读取 applied_config.json / service_prune_state.json，运行中的可选组件仅标记为待核实"
                    .to_string(),
            );
            "隔离保险箱受管理员 DACL 保护（未提权无法对照策略，已通过 HKLM 登记与小米签名核实为本机安装）"
                .to_string()
        }
    };
    lines.push(format!(
        "模式核验: 已登记本机安装（非 files_only） | {patch_record}"
    ));
    lines.push(format!(
        "采样时间: {} | 当前会话: {} | 权限: {}",
        now_local.format_ymd_hms(),
        format_session(self_session),
        if target.is_elevated {
            "管理员"
        } else {
            "标准用户（未提权）"
        }
    ));
    lines.push(format!("内存口径说明: {}", snap.metric_note));

    // 一、分组汇总
    lines.push(String::new());
    lines.push("【一、分组汇总】".to_string());
    let all_groups = [
        &grp_core_app,
        &grp_webview,
        &grp_resurrect,
        &grp_ext_dir,
        &grp_ai_standalone,
        &grp_ext_core_svc,
    ];
    let mut total_procs = 0usize;
    let mut total_known = 0usize;
    let mut total_unknown = 0usize;
    let mut total_bytes = 0u64;
    for g in all_groups {
        lines.push(g.format_line());
        total_procs += g.process_count;
        total_known += g.private_ws_known_count;
        total_unknown += g.private_ws_unknown_count;
        total_bytes = total_bytes.saturating_add(g.private_ws_bytes_sum);
    }
    let mipc_core_plus_wv_bytes = grp_core_app
        .private_ws_bytes_sum
        .saturating_add(grp_webview.private_ws_bytes_sum);
    let mipc_core_plus_wv_cnt = grp_core_app.process_count + grp_webview.process_count;
    let mipc_core_plus_wv_unk =
        grp_core_app.private_ws_unknown_count + grp_webview.private_ws_unknown_count;
    lines.push(format!(
        "• 管家本体 + 专属 WebView2 小计: {mipc_core_plus_wv_cnt} 个进程 | 私有工作集 {}{}",
        format_bytes(mipc_core_plus_wv_bytes),
        if mipc_core_plus_wv_unk > 0 {
            format!("（另有 {mipc_core_plus_wv_unk} 项未知）")
        } else {
            String::new()
        }
    ));
    lines.push(format!(
        "• 以上全部纳入统计进程合计: {total_procs} 个进程 | 已读私有工作集 {}（{total_known}/{total_procs} 项可读{}）",
        format_bytes(total_bytes),
        if total_unknown > 0 {
            format!("，{total_unknown} 项未知")
        } else {
            String::new()
        }
    ));
    lines.push(format!(
        "• 其他应用 WebView2（已排除，不纳入管家统计且绝不触碰）: {other_app_webview_count} 个；无父进程孤儿 WebView2: {orphan_webview_count} 个"
    ));

    // 二、保留核心服务与核心互联进程
    lines.push(String::new());
    lines.push("【二、保留核心服务与核心互联状态】".to_string());
    for &(_, desc, ref svc) in &core_service_snaps {
        lines.push(format_service_line(
            svc,
            desc,
            &by_pid,
            target,
            None,
            &mut unknown_notes,
        ));
    }
    lines.push("• 核心互联与主程序实际进程:".to_string());
    if core_app_procs.is_empty() && ext_core_procs.is_empty() {
        lines.push("  - 未检测到运行中的主程序或核心互联进程".to_string());
    } else {
        for p in core_app_procs.iter().chain(ext_core_procs.iter()) {
            let win_note = if p.name.eq_ignore_ascii_case(MAIN_APP_EXE)
                && verified_main_pids.contains(&p.pid)
            {
                match &main_window_report {
                    Ok(map) => {
                        let vis = map.get(&p.pid).copied().unwrap_or(0);
                        if vis == 0 {
                            " | 可见窗口: 无（已隐藏/托盘驻留）".to_string()
                        } else {
                            format!(" | 可见窗口: {vis} 个（窗口可见）")
                        }
                    }
                    Err(_) => " | 可见窗口: 未知（窗口枚举受限）".to_string(),
                }
            } else {
                String::new()
            };
            let svc_hint = service_pid_hints
                .get(&p.pid)
                .map(|(s, _)| format!(" | 关联服务: {s}"))
                .unwrap_or_default();
            let path_display = match &p.exe_path {
                PathState::Known(path) => sanitize_display_path(path),
                PathState::AccessDenied | PathState::Unavailable => {
                    if let Some((svc_name, Some(svc_path))) = service_pid_hints.get(&p.pid) {
                        format!(
                            "{}（由服务 {svc_name} 注册路径补充: {}）",
                            format_path_state(&p.exe_path),
                            sanitize_display_path(svc_path)
                        )
                    } else {
                        unknown_notes.push(format!(
                            "进程 {} (PID={}) 可执行路径不可访问",
                            p.name, p.pid
                        ));
                        format_path_state(&p.exe_path)
                    }
                }
            };
            lines.push(format!(
                "  - {} (PID={}, {}) | {} | 启动: {} | {}{svc_hint}{win_note}\n    路径: {path_display}",
                p.name,
                p.pid,
                format_session(p.session_id),
                p.memory.format_inline(),
                format_start_time(os, p.create_time_100ns),
                format_parent_relation(p, &by_pid)
            ));
        }
    }
    if !other_dir_main_procs.is_empty() {
        for p in &other_dir_main_procs {
            lines.push(format!(
                "  - ⚠ 非已登记目录的同名主程序: {} (PID={}, {}) | 路径: {}",
                p.name,
                p.pid,
                format_session(p.session_id),
                format_path_state(&p.exe_path)
            ));
        }
    }

    // 三、管家专属 WebView2 子树
    lines.push(String::new());
    lines.push("【三、管家专属 WebView2 子树（父子链 / 启动时间 / 身份核实）】".to_string());
    if verified_main_pids.is_empty() {
        lines.push("• 当前未检测到属于已登记目录的 XiaomiPCManager.exe 运行中。".to_string());
    } else {
        let win_summary = match &main_window_report {
            Ok(map) => {
                let total_vis: usize = map.values().sum();
                if total_vis == 0 {
                    "已核实主程序所有可见窗口均已隐藏（满足手动回收的窗口前提）".to_string()
                } else {
                    format!("主程序当前仍有 {total_vis} 个可见窗口（手动回收将按保护策略跳过）")
                }
            }
            Err(e) => format!("主程序可见窗口状态未知（枚举失败: {e}；手动回收将按安全策略拒绝）"),
        };
        lines.push(format!("• 主程序窗口前提: {win_summary}"));
    }
    if !ambiguous_main_pids.is_empty() {
        lines.push(format!(
            "• ⚠ 检测到路径不可核实的同名主程序 PID={:?}，手动回收将触发歧义保护。",
            ambiguous_main_pids
        ));
    }
    if confirmed_webviews.is_empty() {
        lines.push("• 未检测到归属于当前已登记主程序的 WebView2 子进程。".to_string());
    } else {
        for (p, chain, same_sess) in &confirmed_webviews {
            let role = if chain.len() == 2 {
                "WebView2 根宿主"
            } else {
                "WebView2 子进程"
            };
            let sess_tag =
                if *same_sess && self_session.is_some_and(|cur| p.session_id == Some(cur)) {
                    "身份已核实 · 同会话"
                } else if !same_sess {
                    "⚠ 与主程序跨会话（回收时将跳过）"
                } else {
                    "身份已核实 · 跨调用会话（回收时将跳过）"
                };
            lines.push(format!(
                "  - PID={} ({role}, {}) | {} | 启动: {} | {sess_tag}\n    父子链: {}\n    路径: {}",
                p.pid,
                format_session(p.session_id),
                p.memory.format_inline(),
                format_start_time(os, p.create_time_100ns),
                format_chain(chain),
                format_path_state(&p.exe_path)
            ));
        }
    }
    for (p, reason, preview) in &suspicious_webviews {
        lines.push(format!(
            "  - ⚠ [疑似 PID 复用] msedgewebview2.exe (PID={}, {}) | {} | 启动: {}\n    原因: {reason} | 链路: {preview}",
            p.pid,
            format_session(p.session_id),
            p.memory.format_inline(),
            format_start_time(os, p.create_time_100ns)
        ));
    }
    for (p, reason, preview) in &ambiguous_webviews {
        lines.push(format!(
            "  - ⚠ [归属存疑] msedgewebview2.exe (PID={}, {}) | {} | 启动: {}\n    原因: {reason} | 链路: {preview}",
            p.pid,
            format_session(p.session_id),
            p.memory.format_inline(),
            format_start_time(os, p.create_time_100ns)
        ));
    }
    for (p, main_pid, main_path) in &wrong_dir_webviews {
        lines.push(format!(
            "  - [非当前目录] msedgewebview2.exe (PID={}) 归属其他目录主程序 PID={main_pid}（{main_path}），已排除",
            p.pid
        ));
    }

    // 四、可选与精简目标组件复查（严格对照已应用策略，避免未提权或刻意保留时误报复活）
    lines.push(String::new());
    lines.push("【四、可选与精简目标组件复查（对照已应用策略）】".to_string());
    let mut revived_svc_count = 0usize;
    let mut kept_running_svc_count = 0usize;
    let mut unverified_running_svc_count = 0usize;
    let mut unknown_svc_count = 0usize;
    for &(svc_name, desc, group, ref svc) in &target_service_snaps {
        let policy = target.vault.service_policy(svc_name, group);
        let policy_tag = match &svc.query {
            ServiceQueryState::Installed { state, .. } if state.is_active() => match &policy {
                PolicyExpectation::ShouldBeStopped(mode_desc) => {
                    revived_svc_count += 1;
                    format!(" | ⚠ 疑似复活（已应用策略: {mode_desc}，应停用但仍在运行）")
                }
                PolicyExpectation::IntentionallyKept => {
                    kept_running_svc_count += 1;
                    " | 按策略保留（已应用策略: Keep，属正常策略）".to_string()
                }
                PolicyExpectation::AllowedWithNote(note) => {
                    kept_running_svc_count += 1;
                    format!(" | 按策略允许运行（{note}）")
                }
                PolicyExpectation::UnknownOrUnconfigured(reason) => {
                    unverified_running_svc_count += 1;
                    format!(" | 可选组件仍在运行/待核实（{reason}）")
                }
            },
            ServiceQueryState::AccessDenied(_) | ServiceQueryState::QueryError(_) => {
                unknown_svc_count += 1;
                String::new()
            }
            _ => match &policy {
                PolicyExpectation::ShouldBeStopped(mode_desc) => {
                    format!(" | 策略对照: 已设 {mode_desc}")
                }
                PolicyExpectation::IntentionallyKept => " | 策略对照: Keep（保留）".to_string(),
                PolicyExpectation::AllowedWithNote(note) => format!(" | 策略对照: {note}"),
                PolicyExpectation::UnknownOrUnconfigured(_) => String::new(),
            },
        };
        let base_line = format_service_line(svc, desc, &by_pid, target, None, &mut unknown_notes);
        lines.push(format!("{base_line}{policy_tag}"));
    }
    let mut svc_summary_parts = vec![format!(
        "按策略应停用但仍运行（疑似复活）{revived_svc_count} 项"
    )];
    if kept_running_svc_count > 0 {
        svc_summary_parts.push(format!("按策略保留运行 {kept_running_svc_count} 项"));
    }
    if unverified_running_svc_count > 0 {
        svc_summary_parts.push(format!(
            "可选服务仍在运行/待核实 {unverified_running_svc_count} 项"
        ));
    }
    if unknown_svc_count > 0 {
        svc_summary_parts.push(format!(
            "未知/查询受限 {unknown_svc_count} 项（不可视为正常）"
        ));
    }
    lines.push(format!(
        "• 可选/目标服务复查结论: {}",
        svc_summary_parts.join("，")
    ));

    lines.push("• 可选/目标进程核查:".to_string());
    if resurrect_procs.is_empty() {
        lines.push("  - 当前未发现运行中的上述可选/精简目标组件进程。".to_string());
    } else {
        let mut revived_proc_count = 0usize;
        let mut kept_proc_count = 0usize;
        let mut unverified_proc_count = 0usize;
        for (p, label, group) in &resurrect_procs {
            let policy = target.vault.exe_policy(&p.name, *group);
            let (prefix, policy_verdict) = match &policy {
                PolicyExpectation::ShouldBeStopped(mode_desc) => {
                    revived_proc_count += 1;
                    (
                        "⚠ ",
                        format!("判定: 疑似复活（已应用策略: {mode_desc}，应停用但仍在运行）"),
                    )
                }
                PolicyExpectation::IntentionallyKept => {
                    kept_proc_count += 1;
                    (
                        "",
                        "判定: 按策略保留运行（已应用策略: Keep，属正常策略）".to_string(),
                    )
                }
                PolicyExpectation::AllowedWithNote(note) => {
                    kept_proc_count += 1;
                    ("", format!("判定: 按策略允许运行（{note}，非复活）"))
                }
                PolicyExpectation::UnknownOrUnconfigured(reason) => {
                    unverified_proc_count += 1;
                    (
                        "",
                        format!("判定: 可选组件仍在运行/待核实（{reason}，请对照实际策略核实）"),
                    )
                }
            };
            let own = match &p.exe_path {
                PathState::Known(path) => classify_path_ownership(Some(path), target, None),
                PathState::AccessDenied | PathState::Unavailable => {
                    unknown_notes.push(format!(
                        "可选组件进程 {} (PID={}) 路径不可访问",
                        p.name, p.pid
                    ));
                    "路径不可访问（归属待提权核实）".to_string()
                }
            };
            lines.push(format!(
                "  - {prefix}{} [{label}] (PID={}, {}) | {} | 启动: {} | {}\n    {policy_verdict}\n    路径: {} | 归属: {own}",
                p.name,
                p.pid,
                format_session(p.session_id),
                p.memory.format_inline(),
                format_start_time(os, p.create_time_100ns),
                format_parent_relation(p, &by_pid),
                format_path_state(&p.exe_path)
            ));
        }
        lines.push(format!(
            "  • 进程策略对照汇总: 应停用仍运行（疑似复活）{revived_proc_count} 项 | 按策略保留/允许 {kept_proc_count} 项 | 策略未知/待核实仍在运行 {unverified_proc_count} 项"
        ));
    }

    // 五、OSD 实际进程与 MiDeviceService 日志复查
    lines.push(String::new());
    lines.push("【五、OSD 实际进程与 MiDeviceService 日志复查】".to_string());
    let osd_policy = target.vault.osd_policy();
    let osd_policy_note = match &osd_policy {
        PolicyExpectation::ShouldBeStopped(mode_desc) => {
            format!("已应用策略为 {mode_desc}（预期不运行）")
        }
        PolicyExpectation::IntentionallyKept => {
            "已应用策略为保留（Keep，OSD 保留属正常策略）".to_string()
        }
        PolicyExpectation::AllowedWithNote(note) => format!("策略说明：{note}"),
        PolicyExpectation::UnknownOrUnconfigured(reason) => {
            format!("策略待核实（{reason}；若选择保留 OSD 亦属正常策略）")
        }
    };
    lines.push(format!("• OSD 策略对照: {osd_policy_note}"));
    if osd_running_procs.is_empty() {
        lines
            .push("• OSD 实际进程: 未检测到 OSDLauncher.exe / OSDUtility.exe 运行中。".to_string());
    } else {
        let osd_run_tag = match &osd_policy {
            PolicyExpectation::ShouldBeStopped(mode_desc) => {
                format!("⚠ 疑似复活（策略已设 {mode_desc}）")
            }
            PolicyExpectation::IntentionallyKept => "按策略保留运行（属正常策略）".to_string(),
            PolicyExpectation::AllowedWithNote(note) => format!("按策略允许运行（{note}）"),
            PolicyExpectation::UnknownOrUnconfigured(_) => {
                "可选组件仍在运行/待核实（若保留 OSD 属正常策略）".to_string()
            }
        };
        for p in &osd_running_procs {
            lines.push(format!(
                "• OSD 实际进程 [{osd_run_tag}]: {} (PID={}, {}) | {} | 启动: {} | {} | 路径: {}",
                p.name,
                p.pid,
                format_session(p.session_id),
                p.memory.format_inline(),
                format_start_time(os, p.create_time_100ns),
                format_parent_relation(p, &by_pid),
                format_path_state(&p.exe_path)
            ));
        }
    }
    if osd_disk_files.is_empty() {
        lines.push(
            "• 当前版本目录磁盘 OSD 文件: 未发现 OSDLauncher.exe / OSDUtility.exe".to_string(),
        );
    } else {
        lines.push(format!(
            "• 当前版本目录磁盘 OSD 文件仍存在: {}",
            osd_disk_files.join("、")
        ));
    }
    let registered_osd_utility_exe = target.canonical_dir.join("OSDUtility.exe");
    let osd_utility_current_ver_alive = osd_running_procs.iter().any(|p| {
        p.name.eq_ignore_ascii_case("OSDUtility.exe")
            && self_session.is_some_and(|sess| p.session_id == Some(sess))
            && matches!(
                &p.exe_path,
                PathState::Known(path) if paths_equal_ci(path, &registered_osd_utility_exe)
            )
    });
    let osd_utility_other_session = osd_running_procs.iter().any(|p| {
        p.name.eq_ignore_ascii_case("OSDUtility.exe")
            && self_session.is_some_and(|sess| p.session_id.is_some_and(|ps| ps != sess))
            && matches!(
                &p.exe_path,
                PathState::Known(path) if paths_equal_ci(path, &registered_osd_utility_exe)
            )
    });
    let osd_utility_other_or_unverified = osd_running_procs.iter().any(|p| {
        p.name.eq_ignore_ascii_case("OSDUtility.exe")
            && (!matches!(
                &p.exe_path,
                PathState::Known(path) if paths_equal_ci(path, &registered_osd_utility_exe)
            ) || self_session.is_none()
                || p.session_id.is_none())
    });
    let osd_launcher_alive = osd_running_procs
        .iter()
        .any(|p| p.name.eq_ignore_ascii_case("OSDLauncher.exe"));
    format_osd_log_section(
        &osd_log_status,
        OsdLiveProcessFacts {
            utility_current_ver_alive: osd_utility_current_ver_alive,
            utility_other_session: osd_utility_other_session,
            utility_other_or_unverified: osd_utility_other_or_unverified,
            launcher_alive: osd_launcher_alive,
            service_start_known: mi_device_service_start.is_some(),
        },
        &mut lines,
        &mut unknown_notes,
    );

    // 六、MiRemoteDeskService 与单独安装 AIService 及 AIBroker 归属与运行状态
    lines.push(String::new());
    lines.push(
        "【六、扩展与独立组件归属（MiRemoteDeskService / 单独安装 AIService / AIBroker）】"
            .to_string(),
    );
    lines.push(format_service_line(
        &remote_desk_svc,
        "小米远程桌面服务",
        &by_pid,
        target,
        Some("远程桌面独立组件"),
        &mut unknown_notes,
    ));
    for p in &remote_desk_procs {
        let own = match &p.exe_path {
            PathState::Known(path) => {
                classify_path_ownership(Some(path), target, Some("远程桌面组件"))
            }
            PathState::AccessDenied | PathState::Unavailable => {
                if let Some((svc_name, Some(svc_path))) = service_pid_hints.get(&p.pid) {
                    format!(
                        "{}（按服务 {svc_name} 注册路径）",
                        classify_path_ownership(Some(svc_path), target, Some("远程桌面组件"))
                    )
                } else {
                    "路径不可访问（归属待核实）".to_string()
                }
            }
        };
        lines.push(format!(
            "  - 进程 {} (PID={}, {}) | {} | 启动: {} | {} | 归属: {own}",
            p.name,
            p.pid,
            format_session(p.session_id),
            p.memory.format_inline(),
            format_start_time(os, p.create_time_100ns),
            format_parent_relation(p, &by_pid)
        ));
    }

    lines.push(format_service_line(
        &ai_service_svc,
        "单独安装 AI 服务",
        &by_pid,
        target,
        Some("独立安装 AIService"),
        &mut unknown_notes,
    ));

    // AIBroker：既核查是否有同名系统服务，也核查实际进程与父子链归属。
    match &ai_broker_svc.query {
        ServiceQueryState::NotInstalled => {
            lines.push("- AIBroker (AI 代理组件): 无同名 Windows 系统服务（通常由 AIService 拉起为代理进程）".to_string());
        }
        _ => {
            lines.push(format_service_line(
                &ai_broker_svc,
                "AI 代理服务",
                &by_pid,
                target,
                Some("独立安装 AI 组件"),
                &mut unknown_notes,
            ));
        }
    }
    if ai_standalone_procs.is_empty() {
        lines.push(
            "  - 当前未检测到运行中的 AIService.exe / AIBroker.exe / MiAIHost.exe 进程。"
                .to_string(),
        );
    } else {
        for p in &ai_standalone_procs {
            let parent_is_ai_service = by_pid.get(&p.parent_pid).is_some_and(|parent| {
                parent.name.eq_ignore_ascii_case("AIService.exe")
                    && match (parent.create_time_100ns, p.create_time_100ns) {
                        (Some(pct), Some(cct)) => pct <= cct,
                        _ => false,
                    }
            });
            let (path_desc, own_desc) = match &p.exe_path {
                PathState::Known(path) => (
                    sanitize_display_path(path),
                    classify_path_ownership(Some(path), target, Some("独立安装 AIService 组件")),
                ),
                PathState::AccessDenied | PathState::Unavailable => {
                    if let Some((svc_name, Some(svc_path))) = service_pid_hints.get(&p.pid) {
                        (
                            format!(
                                "{}（服务 {svc_name} 注册路径: {}）",
                                format_path_state(&p.exe_path),
                                sanitize_display_path(svc_path)
                            ),
                            classify_path_ownership(
                                Some(svc_path),
                                target,
                                Some("独立安装 AIService 组件"),
                            ),
                        )
                    } else if p.name.eq_ignore_ascii_case("AIBroker.exe") && parent_is_ai_service {
                        unknown_notes.push(format!(
                            "AIBroker.exe (PID={}) 路径不可访问，仅按已核实父进程关联 AIService",
                            p.pid
                        ));
                        (
                            format_path_state(&p.exe_path),
                            "按已核实父进程 AIService.exe 关联独立安装 AI 组件（自身路径权限受限待核实）".to_string(),
                        )
                    } else {
                        unknown_notes
                            .push(format!("{} (PID={}) 路径不可访问，归属未知", p.name, p.pid));
                        (
                            format_path_state(&p.exe_path),
                            "归属未知（路径不可访问）".to_string(),
                        )
                    }
                }
            };
            lines.push(format!(
                "  - 进程 {} (PID={}, {}) | {} | 启动: {} | {}\n    路径: {path_desc} | 归属: {own_desc}",
                p.name,
                p.pid,
                format_session(p.session_id),
                p.memory.format_inline(),
                format_start_time(os, p.create_time_100ns),
                format_parent_relation(p, &by_pid)
            ));
        }
    }

    if !other_in_dir_procs.is_empty() {
        lines.push("• 当前安装目录内其他运行进程:".to_string());
        for p in &other_in_dir_procs {
            lines.push(format!(
                "  - {} (PID={}, {}) | {} | 启动: {} | 路径: {}",
                p.name,
                p.pid,
                format_session(p.session_id),
                p.memory.format_inline(),
                format_start_time(os, p.create_time_100ns),
                format_path_state(&p.exe_path)
            ));
        }
    }

    // 七、未知与权限受限项汇总
    lines.push(String::new());
    lines.push("【七、权限受限与不确定项提示】".to_string());
    if unknown_notes.is_empty() {
        lines.push("- 本次复查未出现权限受限或无法判定的项目。".to_string());
    } else {
        let unique: BTreeSet<String> = unknown_notes.into_iter().collect();
        for note in unique {
            lines.push(format!("- 未知/受限: {note}"));
        }
    }

    Ok(lines.join("\n"))
}

#[derive(Debug, Clone, Copy)]
struct OsdLiveProcessFacts {
    utility_current_ver_alive: bool,
    utility_other_session: bool,
    utility_other_or_unverified: bool,
    launcher_alive: bool,
    service_start_known: bool,
}

fn format_osd_log_section(
    status: &OsdLogStatus,
    live: OsdLiveProcessFacts,
    lines: &mut Vec<String>,
    unknown_notes: &mut Vec<String>,
) {
    match status {
        OsdLogStatus::Missing { path_display } => {
            lines.push(format!(
                "• MiDeviceService 日志: 缺失（未找到 {path_display}；无日志不影响其余扫描，但无法据此判断 OSD 重试记录）"
            ));
        }
        OsdLogStatus::Inaccessible {
            path_display,
            reason,
        } => {
            unknown_notes.push(format!("MiDeviceService 日志不可访问（{reason}）"));
            lines.push(format!(
                "• MiDeviceService 日志: 不可访问（{path_display}，原因: {reason}；状态未知，不可视为无异常）"
            ));
        }
        OsdLogStatus::Empty {
            path_display,
            file_modified,
        } => {
            let mtime = file_modified
                .map(LocalTimestamp::format_ymd_hms)
                .unwrap_or_else(|| "未知".to_string());
            lines.push(format!(
                "• MiDeviceService 日志: 空文件（0 字节，最后修改: {mtime}，路径: {path_display}；无 OSD 异常记录）"
            ));
        }
        OsdLogStatus::Analyzed(a) => {
            let scope = if a.scanned_tail_only {
                format!(
                    "已扫描末尾 2 MiB（文件总大小 {}，共 {} 行）",
                    format_bytes(a.file_size_bytes),
                    a.total_lines_scanned
                )
            } else {
                format!(
                    "全文扫描（{}，共 {} 行）",
                    format_bytes(a.file_size_bytes),
                    a.total_lines_scanned
                )
            };
            let mtime = a
                .file_modified
                .map(LocalTimestamp::format_ymd_hms)
                .unwrap_or_else(|| "未知".to_string());
            lines.push(format!(
                "• MiDeviceService 日志（已按隐私规范隐藏原文）: {} | {scope} | 最后修改: {mtime}",
                a.path_display
            ));

            let latest_desc = match (a.latest_osd_hit_ts, a.latest_osd_hit_age_secs) {
                (Some(ts), Some(age)) => {
                    format!("{}（{}）", ts.format_ymd_hms(), format_relative_age(age))
                }
                (Some(ts), None) => ts.format_ymd_hms(),
                (None, _) => "无有效时间戳命中".to_string(),
            };

            let latest_wait_desc =
                match (a.latest_wait_infinite_ts, a.latest_wait_infinite_age_secs) {
                    (Some(ts), Some(age)) => {
                        format!("{}（{}）", ts.format_ymd_hms(), format_relative_age(age))
                    }
                    (Some(ts), None) => ts.format_ymd_hms(),
                    (None, _) => "无有效时间戳命中".to_string(),
                };

            let freshness_label = match a.latest_signal {
                OsdMonitorLatestSignal::WaitInfiniteCurrentRun => {
                    if live.utility_current_ver_alive {
                        "本轮日志曾进入 MonitorOSDUtility wait INFINITE（其后未见缺失或退出记录），且当前会话存在登记版本根目录 OSDUtility.exe（不直接断言当前线程仍阻塞，前序缺失未再重复）".to_string()
                    } else if live.utility_other_session {
                        "日志曾记录 MonitorOSDUtility wait INFINITE，但 OSDUtility.exe 位于其他 Windows 会话而非当前会话（不可视为当前会话持续等待或已停止轮询）".to_string()
                    } else if live.launcher_alive {
                        "日志曾记录 MonitorOSDUtility wait INFINITE，但当前仅见 OSDLauncher.exe、未见本会话登记版本根目录 OSDUtility.exe（不可视为持续等待或已停止轮询）".to_string()
                    } else if live.utility_other_or_unverified {
                        "日志曾记录 MonitorOSDUtility wait INFINITE，但运行中的 OSDUtility.exe 不属于登记版本根目录或会话/路径不可核实（不可视为当前版本持续等待）".to_string()
                    } else {
                        "日志曾记录 MonitorOSDUtility wait INFINITE，但当前未检测到本会话登记版本根目录 OSDUtility.exe 存活（不可视为持续等待或已停止轮询）".to_string()
                    }
                }
                OsdMonitorLatestSignal::MonitorExitedCurrentRun => {
                    "日志中存在更晚的 MonitorOSDUtility Exit! 记录，已推翻先前的 wait INFINITE 状态（不可视为仍处于等待态或已停止轮询）".to_string()
                }
                OsdMonitorLatestSignal::WaitInfiniteHistoricalOrUnverified => {
                    if a.wait_earlier_than_service_start {
                        "旧日志 / 历史记录（MonitorOSDUtility wait INFINITE 早于当前 MiDeviceService 启动时间，不可视为本轮持续等待或已停轮询）".to_string()
                    } else if !live.service_start_known {
                        unknown_notes.push(
                            "无法获取当前 MiDeviceService 启动时间，无法核实 wait INFINITE 是否属于本轮服务".to_string(),
                        );
                        "未核实（缺少当前 MiDeviceService 启动时间，不能仅凭日志断定本轮处于持续等待）".to_string()
                    } else {
                        "历史或待核实的 wait INFINITE 记录（不可视为当前持续等待）".to_string()
                    }
                }
                OsdMonitorLatestSignal::TimestampUncertain => {
                    unknown_notes.push(
                        "MiDeviceService 日志存在缺失时间戳或时钟超前记录，无法确认最新 OSD 监听状态".to_string(),
                    );
                    "时效存疑（存在缺少有效时间戳或超前于本机时钟的记录，不可视为持续等待或已停轮询）".to_string()
                }
                OsdMonitorLatestSignal::MissingCurrentRun
                | OsdMonitorLatestSignal::MissingHistorical
                | OsdMonitorLatestSignal::None => match a.freshness {
                    OsdLogFreshness::ActiveRecent => {
                        if a.recent_10m_hits <= 1 {
                            if live.utility_current_ver_alive {
                                "近 10 分钟仅出现 1 次单条缺失（暂未重复，当前版本 OSDUtility.exe 在运行，尚不足以判定持续轮询）".to_string()
                            } else if live.launcher_alive {
                                "近 10 分钟仅出现 1 次单条缺失（暂未重复；当前仅见 OSDLauncher.exe，未见当前版本 OSDUtility.exe，尚不足以判定持续轮询）".to_string()
                            } else {
                                "近 10 分钟仅出现 1 次单条缺失（暂未重复，且当前无当前版本 OSDUtility.exe 运行，尚不足以判定持续轮询）".to_string()
                            }
                        } else if live.utility_current_ver_alive {
                            format!(
                                "近期重复缺失触发（近 10 分钟重复 {} 次，且其后未见有效 wait INFINITE；当前版本 OSDUtility.exe 存活，需复核是否反复重启）",
                                a.recent_10m_hits
                            )
                        } else if live.launcher_alive {
                            format!(
                                "近期重复缺失触发（近 10 分钟重复 {} 次，且其后未见有效 wait INFINITE；当前仅见 OSDLauncher.exe，未见当前版本 OSDUtility.exe）",
                                a.recent_10m_hits
                            )
                        } else {
                            format!(
                                "近期重复缺失触发（近 10 分钟重复 {} 次，且其后未见有效 wait INFINITE，当前无当前版本 OSDUtility.exe 运行）",
                                a.recent_10m_hits
                            )
                        }
                    }
                    OsdLogFreshness::RecentSilent => {
                        "24 小时内曾触发缺失，近 10 分钟未见新记录（未见重复）".to_string()
                    }
                    OsdLogFreshness::StaleOldLog => {
                        if a.earlier_than_current_service_start {
                            "旧日志 / 历史记录（最新缺失早于当前 MiDeviceService 启动时间）".to_string()
                        } else {
                            "旧日志 / 历史记录（超过 24 小时未再出现或日志文件本身已陈旧）".to_string()
                        }
                    }
                    OsdLogFreshness::NoHitsFreshLog => {
                        "日志较新（24 小时内有更新），扫描范围内未见 OSD 缺失告警".to_string()
                    }
                    OsdLogFreshness::TimestampUncertain => {
                        unknown_notes.push(
                            "MiDeviceService 日志时间戳缺失或存在时钟超前偏移，时效无法确认"
                                .to_string(),
                        );
                        "时效存疑（存在缺少有效时间戳或超前于本机时钟的记录）".to_string()
                    }
                },
            };

            lines.push(format!(
                "  - OSD is not running! 统计: 近 10 分钟 {} 次 | 近 1 小时 {} 次 | 近 24 小时 {} 次 | 扫描窗口累计 {} 次",
                a.recent_10m_hits, a.recent_1h_hits, a.recent_24h_hits, a.total_osd_hits
            ));
            if a.total_wait_infinite_hits > 0 {
                let wait_scope = if a.wait_earlier_than_service_start {
                    "早于当前服务启动（历史记录）"
                } else if !live.service_start_known {
                    "当前服务启动时间未知（待核实）"
                } else if a.latest_signal == OsdMonitorLatestSignal::WaitInfiniteCurrentRun {
                    "本轮服务期且晚于前序缺失与退出记录"
                } else if a.latest_signal == OsdMonitorLatestSignal::MonitorExitedCurrentRun {
                    "已被更晚的 MonitorOSDUtility Exit! 推翻"
                } else {
                    "已被后续缺失记录或异常覆盖"
                };
                lines.push(format!(
                    "  - MonitorOSDUtility wait INFINITE 统计: 累计 {} 次 | 最新: {latest_wait_desc}（{wait_scope}）",
                    a.total_wait_infinite_hits
                ));
            }
            if a.total_wait_exit_hits > 0 {
                let latest_exit_desc = match (a.latest_wait_exit_ts, a.latest_wait_exit_age_secs) {
                    (Some(ts), Some(age)) => {
                        format!("{}（{}）", ts.format_ymd_hms(), format_relative_age(age))
                    }
                    (Some(ts), None) => ts.format_ymd_hms(),
                    (None, _) => "无有效时间戳命中".to_string(),
                };
                lines.push(format!(
                    "  - MonitorOSDUtility Exit! 统计: 累计 {} 次 | 最新: {latest_exit_desc}",
                    a.total_wait_exit_hits
                ));
            }
            if a.total_osd_hits > 0 {
                let repeat_note = if a.recent_10m_hits >= 2 {
                    format!("近 10 分钟有重复（{} 次）", a.recent_10m_hits)
                } else if a.recent_10m_hits == 1 {
                    "近 10 分钟单次（暂未重复）".to_string()
                } else {
                    "近 10 分钟无新增".to_string()
                };
                lines.push(format!(
                    "  - 最新命中与时效: {latest_desc} | {repeat_note} | 判定: {freshness_label}"
                ));
            } else {
                let any_ts = a
                    .latest_any_log_ts
                    .map(LocalTimestamp::format_ymd_hms)
                    .unwrap_or_else(|| "未知".to_string());
                lines.push(format!(
                    "  - 日志最新记录时间: {any_ts} | 判定: {freshness_label}"
                ));
            }
            let total_no_ts =
                a.hits_without_valid_ts + a.wait_without_valid_ts + a.wait_exit_without_valid_ts;
            let total_future =
                a.future_skew_hits + a.wait_future_skew_hits + a.wait_exit_future_skew_hits;
            if total_no_ts > 0 || total_future > 0 {
                lines.push(format!(
                    "  - ⚠ 时间戳异常命中: 无有效时间戳 {total_no_ts} 次，超前本机时钟 {total_future} 次"
                ));
            }
        }
    }
}

/// 单个通过初筛、待二次核实并回收的 WebView2 候选进程。
#[derive(Debug, Clone)]
struct TrimCandidate {
    pid: u32,
    parent_pid: u32,
    create_time_100ns: u64,
    exe_path: PathBuf,
    chain: Vec<ChainNode>,
    snapshot_mem: MemoryStats,
}

#[derive(Debug, Clone)]
struct TrimSuccess {
    pid: u32,
    chain_desc: String,
    before: MemoryStats,
    after: MemoryStats,
}

#[derive(Debug, Clone)]
struct TrimSkip {
    pid: u32,
    name: String,
    reason: String,
}

#[derive(Debug, Clone)]
struct TrimErrorRecord {
    pid: u32,
    name: String,
    reason: String,
}

/// 当前会话内已通过路径、启动时间与唯一性校验的管家主进程身份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BoundMainRoot {
    pub pid: u32,
    pub create_time_100ns: u64,
    pub session_id: u32,
    pub exe_path: PathBuf,
}

/// 在当前会话内查找唯一、已核验路径与启动时间的已登记版 `XiaomiPCManager.exe`；
/// 0 个、多主进程或存在路径不可读同名主进程均严格拒绝。
pub(super) fn find_unique_bound_main_root(
    target: &RegisteredTarget,
    os: &dyn RuntimeOs,
) -> Result<BoundMainRoot> {
    let self_session = os.current_session_id()?;
    let snap = os.snapshot_processes()?;
    let registered_main_exe = target.canonical_dir.join(MAIN_APP_EXE);

    let mut verified_same: Vec<&ProcessEntry> = Vec::new();
    let mut verified_other_session = 0usize;
    let mut other_dir = 0usize;
    let mut blocking_ambiguous: Vec<&ProcessEntry> = Vec::new();

    for p in &snap.processes {
        if !p.name.eq_ignore_ascii_case(MAIN_APP_EXE) {
            continue;
        }
        match &p.exe_path {
            PathState::Known(path) if paths_equal_ci(path, &registered_main_exe) => {
                if p.create_time_100ns.filter(|&ct| ct > 0).is_none() || p.session_id.is_none() {
                    if p.session_id.is_none() || p.session_id == Some(self_session) {
                        blocking_ambiguous.push(p);
                    }
                } else if p.session_id == Some(self_session) {
                    verified_same.push(p);
                } else {
                    verified_other_session += 1;
                }
            }
            PathState::Known(_) => other_dir += 1,
            PathState::AccessDenied | PathState::Unavailable => {
                if p.session_id.is_none() || p.session_id == Some(self_session) {
                    blocking_ambiguous.push(p);
                }
            }
        }
    }

    if !blocking_ambiguous.is_empty() {
        let pids: Vec<String> = blocking_ambiguous
            .iter()
            .map(|p| format!("PID={} ({})", p.pid, format_path_state(&p.exe_path)))
            .collect();
        anyhow::bail!(
            "当前会话检测到无法核实身份的同名 XiaomiPCManager.exe（{}），为防归属歧义已拒绝绑定",
            pids.join("、")
        );
    }

    if verified_same.is_empty() {
        let mut extra = Vec::new();
        if verified_other_session > 0 {
            extra.push(format!(
                "其他会话存在 {verified_other_session} 个已登记主程序"
            ));
        }
        if other_dir > 0 {
            extra.push(format!("其他目录存在 {other_dir} 个同名主程序"));
        }
        let suffix = if extra.is_empty() {
            String::new()
        } else {
            format!("（{}，已跳过）", extra.join("；"))
        };
        anyhow::bail!(
            "当前会话 S{self_session} 未检测到运行中的已登记版 XiaomiPCManager.exe{suffix}。请先启动小米电脑管家后再开启自动回收（按需绑定，不设后台轮询）"
        );
    }

    if verified_same.len() > 1 {
        let pids: Vec<String> = verified_same
            .iter()
            .map(|p| format!("PID={}", p.pid))
            .collect();
        anyhow::bail!(
            "当前会话 S{self_session} 检测到 {} 个已登记版 XiaomiPCManager.exe 主进程（{}），为防多主进程归属歧义已拒绝绑定",
            verified_same.len(),
            pids.join("、")
        );
    }

    let root = verified_same[0];
    let create_time_100ns = root
        .create_time_100ns
        .filter(|&ct| ct > 0)
        .ok_or_else(|| anyhow::anyhow!("管家主进程启动时间不可用"))?;
    let exe_path = match &root.exe_path {
        PathState::Known(p) => p.clone(),
        _ => anyhow::bail!("管家主进程路径不可用"),
    };

    Ok(BoundMainRoot {
        pid: root.pid,
        create_time_100ns,
        session_id: self_session,
        exe_path,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TrimInvocationMode {
    ManualOnce,
    AutoOnHide {
        bound_root_pid: u32,
        bound_root_create_time_100ns: u64,
        stable_hidden_secs: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TrimCancelReason {
    StopRequested,
    BoundProcessExited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TrimOutcomeKind {
    Trimmed,
    NoCandidates,
    BlockedVisibleWindow,
    BlockedAmbiguousOrMultiMain,
    BlockedEnumError,
    CancelledByStop,
    BoundRootExited,
}

#[derive(Debug, Clone)]
pub(super) struct TrimExecutionOutcome {
    pub report: String,
    pub kind: TrimOutcomeKind,
    pub trimmed_count: usize,
    pub pws_before_bytes: u64,
    pub pws_after_bytes: u64,
    pub pws_paired: usize,
    pub bound_root_exited: bool,
    pub cancelled_by_stop: bool,
    pub short_summary: String,
}

/// 执行手动一次性安全 WebView2 工作集回收（严格门禁 + 二次句柄绑定核实）。
pub(super) fn run_trim_webview(target: &RegisteredTarget, os: &dyn RuntimeOs) -> Result<String> {
    run_trim_webview_detailed(target, os, TrimInvocationMode::ManualOnce, &|| None)
        .map(|out| out.report)
}

/// 执行手动或自动 WebView2 工作集回收（统一复用路径/身份/父子/时间/可见/多主进程/取消门禁）。
pub(super) fn run_trim_webview_detailed(
    target: &RegisteredTarget,
    os: &dyn RuntimeOs,
    mode: TrimInvocationMode,
    cancel_check: &dyn Fn() -> Option<TrimCancelReason>,
) -> Result<TrimExecutionOutcome> {
    let now_local = os.now_local();
    let self_session = os.current_session_id()?;
    let snap = os.snapshot_processes()?;
    let by_pid: HashMap<u32, &ProcessEntry> = snap.processes.iter().map(|p| (p.pid, p)).collect();
    let registered_main_exe = target.canonical_dir.join(MAIN_APP_EXE);

    let mut verified_roots_same_session: Vec<&ProcessEntry> = Vec::new();
    let mut verified_roots_other_session: Vec<&ProcessEntry> = Vec::new();
    let mut ambiguous_roots: Vec<&ProcessEntry> = Vec::new();
    let mut other_dir_roots: Vec<&ProcessEntry> = Vec::new();

    for p in &snap.processes {
        if !p.name.eq_ignore_ascii_case(MAIN_APP_EXE) {
            continue;
        }
        match &p.exe_path {
            PathState::Known(path) if paths_equal_ci(path, &registered_main_exe) => {
                if p.create_time_100ns.filter(|&ct| ct > 0).is_none() || p.session_id.is_none() {
                    ambiguous_roots.push(p);
                } else if p.session_id == Some(self_session) {
                    verified_roots_same_session.push(p);
                } else {
                    verified_roots_other_session.push(p);
                }
            }
            PathState::Known(_) => other_dir_roots.push(p),
            PathState::AccessDenied | PathState::Unavailable => ambiguous_roots.push(p),
        }
    }

    let mut skipped: Vec<TrimSkip> = Vec::new();
    let mut perm_errors: Vec<TrimErrorRecord> = Vec::new();
    let mut trimmed: Vec<TrimSuccess> = Vec::new();
    let mut excluded_other_apps = 0usize;
    let mut excluded_orphans = 0usize;

    let (title_line, boundary_line) = match mode {
        TrimInvocationMode::ManualOnce => (
            "═══ BetterMiPC 手动 WebView2 工作集回收报告（一次性） ═══".to_string(),
            format!(
                "口径与边界说明: {}；本次为手动一次性 EmptyWorkingSet（自动回收需在后台优化页单独开启），不保证固定长期收益（系统按需换回页属正常行为），绝不触碰其他应用与核心互联服务。",
                snap.metric_note
            ),
        ),
        TrimInvocationMode::AutoOnHide {
            bound_root_pid,
            stable_hidden_secs,
            ..
        } => (
            "═══ BetterMiPC 自动 WebView2 工作集回收报告（主窗退托盘稳定隐藏触发） ═══".to_string(),
            format!(
                "口径与边界说明: {}；本次由主窗显示转稳定隐藏 {stable_hidden_secs} 秒后自动执行单次 EmptyWorkingSet（仅绑定当前会话唯一主程序 PID={bound_root_pid}，重开立即取消，管家退出自动结束，不装自启/服务/任务），不保证固定长期收益，绝不触碰其他应用与核心互联服务。",
                snap.metric_note
            ),
        ),
    };

    let mut header_lines = vec![
        title_line,
        format!(
            "已登记版本: {} | 目标路径: {}",
            target.version, target.display_dir
        ),
        format!(
            "执行时间: {} | 当前会话: S{} | 权限: {}",
            now_local.format_ymd_hms(),
            self_session,
            if target.is_elevated {
                "管理员"
            } else {
                "标准用户（未提权）"
            }
        ),
        boundary_line,
    ];

    // 门禁 0：入口即响应外部停止或主进程退出取消信号。
    if let Some(reason) = cancel_check() {
        let (kind, msg, exited, stopped) = match reason {
            TrimCancelReason::StopRequested => (
                TrimOutcomeKind::CancelledByStop,
                "收到停止指令，已取消本次回收",
                false,
                true,
            ),
            TrimCancelReason::BoundProcessExited => (
                TrimOutcomeKind::BoundRootExited,
                "绑定的管家主进程已退出，已中止本次回收",
                true,
                false,
            ),
        };
        header_lines.push(format!("门禁结果: 已中止回收 —— {msg}。"));
        return Ok(TrimExecutionOutcome {
            report: header_lines.join("\n"),
            kind,
            trimmed_count: 0,
            pws_before_bytes: 0,
            pws_after_bytes: 0,
            pws_paired: 0,
            bound_root_exited: exited,
            cancelled_by_stop: stopped,
            short_summary: msg.to_string(),
        });
    }

    // 门禁 1：检查是否存在同会话或未知会话的歧义同名主程序。
    let blocking_ambiguous_roots: Vec<&ProcessEntry> = ambiguous_roots
        .iter()
        .copied()
        .filter(|p| p.session_id.is_none() || p.session_id == Some(self_session))
        .collect();
    if !blocking_ambiguous_roots.is_empty() {
        let pids: Vec<String> = blocking_ambiguous_roots
            .iter()
            .map(|p| format!("PID={} ({})", p.pid, format_path_state(&p.exe_path)))
            .collect();
        header_lines.push(format!(
            "门禁结果: 已跳过全部回收 —— 检测到无法核实身份的同名 XiaomiPCManager.exe（{}），为防归属歧义已拒绝执行。",
            pids.join("、")
        ));
        return Ok(TrimExecutionOutcome {
            report: header_lines.join("\n"),
            kind: TrimOutcomeKind::BlockedAmbiguousOrMultiMain,
            trimmed_count: 0,
            pws_before_bytes: 0,
            pws_after_bytes: 0,
            pws_paired: 0,
            bound_root_exited: false,
            cancelled_by_stop: false,
            short_summary: "检测到身份不明的同名主进程，已跳过".to_string(),
        });
    }

    // 门禁 2：当前会话必须存在且仅存在一个已核实的登记版主程序。
    if verified_roots_same_session.is_empty() {
        let mut extra = Vec::new();
        if !verified_roots_other_session.is_empty() {
            extra.push(format!(
                "其他会话存在 {} 个已登记主程序（跨会话已跳过）",
                verified_roots_other_session.len()
            ));
        }
        if !other_dir_roots.is_empty() {
            extra.push(format!(
                "其他目录存在 {} 个同名主程序（非已登记目录已跳过）",
                other_dir_roots.len()
            ));
        }
        let suffix = if extra.is_empty() {
            String::new()
        } else {
            format!("（{}）", extra.join("；"))
        };
        header_lines.push(format!(
            "门禁结果: 未执行回收 —— 当前会话 S{self_session} 未检测到运行中的已登记版 XiaomiPCManager.exe{suffix}。"
        ));
        let exited = matches!(mode, TrimInvocationMode::AutoOnHide { .. });
        return Ok(TrimExecutionOutcome {
            report: header_lines.join("\n"),
            kind: if exited {
                TrimOutcomeKind::BoundRootExited
            } else {
                TrimOutcomeKind::NoCandidates
            },
            trimmed_count: 0,
            pws_before_bytes: 0,
            pws_after_bytes: 0,
            pws_paired: 0,
            bound_root_exited: exited,
            cancelled_by_stop: false,
            short_summary: "当前会话未检测到已登记版管家主程序".to_string(),
        });
    }

    if verified_roots_same_session.len() > 1 {
        let pids: Vec<String> = verified_roots_same_session
            .iter()
            .map(|p| format!("PID={}", p.pid))
            .collect();
        let bound_missing = match mode {
            TrimInvocationMode::AutoOnHide {
                bound_root_pid,
                bound_root_create_time_100ns,
                ..
            } => !verified_roots_same_session.iter().any(|p| {
                p.pid == bound_root_pid && p.create_time_100ns == Some(bound_root_create_time_100ns)
            }),
            TrimInvocationMode::ManualOnce => false,
        };
        header_lines.push(format!(
            "门禁结果: 已跳过全部回收 —— 当前会话 S{self_session} 检测到 {} 个已登记版 XiaomiPCManager.exe 主进程（{}），为防多主进程归属歧义已拒绝执行。",
            verified_roots_same_session.len(),
            pids.join("、")
        ));
        return Ok(TrimExecutionOutcome {
            report: header_lines.join("\n"),
            kind: if bound_missing {
                TrimOutcomeKind::BoundRootExited
            } else {
                TrimOutcomeKind::BlockedAmbiguousOrMultiMain
            },
            trimmed_count: 0,
            pws_before_bytes: 0,
            pws_after_bytes: 0,
            pws_paired: 0,
            bound_root_exited: bound_missing,
            cancelled_by_stop: false,
            short_summary: format!(
                "检测到 {} 个同会话管家主进程，为防歧义已跳过",
                verified_roots_same_session.len()
            ),
        });
    }

    let unique_root = verified_roots_same_session[0];
    if let TrimInvocationMode::AutoOnHide {
        bound_root_pid,
        bound_root_create_time_100ns,
        ..
    } = mode
        && (unique_root.pid != bound_root_pid
            || unique_root.create_time_100ns != Some(bound_root_create_time_100ns))
    {
        header_lines.push(format!(
            "门禁结果: 已中止回收 —— 原绑定主程序 PID={bound_root_pid} 已退出或启动时间变化（当前为 PID={}），已拒绝跨实例回收。",
            unique_root.pid
        ));
        return Ok(TrimExecutionOutcome {
            report: header_lines.join("\n"),
            kind: TrimOutcomeKind::BoundRootExited,
            trimmed_count: 0,
            pws_before_bytes: 0,
            pws_after_bytes: 0,
            pws_paired: 0,
            bound_root_exited: true,
            cancelled_by_stop: false,
            short_summary: format!("原绑定管家主进程 PID={bound_root_pid} 已退出或变更"),
        });
    }

    // 收集候选 WebView2 进程（先做严格子树与会话初筛，并同步统计被跳过/排除项）。
    let mut candidates: Vec<TrimCandidate> = Vec::new();
    for p in &snap.processes {
        if !p.name.eq_ignore_ascii_case(WEBVIEW2_EXE) {
            continue;
        }
        match trace_webview2_ancestry(p, &by_pid, &target.canonical_dir) {
            WebView2Ancestry::Confirmed {
                chain,
                same_session_as_root,
            } => {
                let root_node = chain.first();
                let root_sess = root_node.map(|n| n.session_id);
                if !same_session_as_root
                    || p.session_id != Some(self_session)
                    || root_sess != Some(self_session)
                {
                    skipped.push(TrimSkip {
                        pid: p.pid,
                        name: p.name.clone(),
                        reason: format!(
                            "会话不一致（进程 {}，主程序 {}，当前调用 S{self_session}）",
                            format_session(p.session_id),
                            format_session(root_sess)
                        ),
                    });
                    continue;
                }
                if root_node.is_none_or(|r| {
                    r.pid != unique_root.pid
                        || Some(r.create_time_100ns) != unique_root.create_time_100ns
                }) {
                    skipped.push(TrimSkip {
                        pid: p.pid,
                        name: p.name.clone(),
                        reason: "归属根主程序与当前绑定唯一主程序不一致，已跳过".to_string(),
                    });
                    continue;
                }
                if is_core_or_protected_exe_name(&p.name) {
                    skipped.push(TrimSkip {
                        pid: p.pid,
                        name: p.name.clone(),
                        reason: "命中核心互联保护白名单".to_string(),
                    });
                    continue;
                }
                let Some(leaf) = chain.last() else {
                    continue;
                };
                candidates.push(TrimCandidate {
                    pid: p.pid,
                    parent_pid: p.parent_pid,
                    create_time_100ns: leaf.create_time_100ns,
                    exe_path: leaf.exe_path.clone(),
                    chain,
                    snapshot_mem: p.memory,
                });
            }
            WebView2Ancestry::SuspiciousPidReuse { reason, .. } => {
                skipped.push(TrimSkip {
                    pid: p.pid,
                    name: p.name.clone(),
                    reason: format!("防 PID 复用拦截：{reason}"),
                });
            }
            WebView2Ancestry::WrongXiaomiInstall {
                main_pid,
                main_path,
            } => {
                skipped.push(TrimSkip {
                    pid: p.pid,
                    name: p.name.clone(),
                    reason: format!("归属非已登记目录主程序 PID={main_pid}（{main_path}）"),
                });
            }
            WebView2Ancestry::Ambiguous { reason, .. } => {
                skipped.push(TrimSkip {
                    pid: p.pid,
                    name: p.name.clone(),
                    reason: format!("身份/链路存疑：{reason}"),
                });
            }
            WebView2Ancestry::Orphan { .. } => {
                excluded_orphans += 1;
            }
            WebView2Ancestry::OtherApp { .. } => {
                excluded_other_apps += 1;
            }
        }
    }
    candidates.sort_by_key(|c| c.pid);

    // 门禁 3：主程序及候选 WebView2 全部可见窗口必须处于隐藏状态。
    let mut win_check_pids: Vec<u32> = vec![unique_root.pid];
    for c in &candidates {
        if !win_check_pids.contains(&c.pid) {
            win_check_pids.push(c.pid);
        }
    }
    match os.list_top_level_windows(&win_check_pids) {
        Err(err) => {
            header_lines.push(format!(
                "门禁结果: 已跳过全部回收 —— 无法枚举主程序可见窗口（{err:#}）。按安全策略绝不将未知视作隐藏，未触碰任何进程。"
            ));
            for c in &candidates {
                skipped.push(TrimSkip {
                    pid: c.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: "无法核实主程序窗口是否隐藏（EnumWindows 失败）".to_string(),
                });
            }
            let report = render_trim_report(
                header_lines,
                &trimmed,
                &skipped,
                &perm_errors,
                excluded_other_apps,
                excluded_orphans,
            );
            return Ok(TrimExecutionOutcome {
                report,
                kind: TrimOutcomeKind::BlockedEnumError,
                trimmed_count: 0,
                pws_before_bytes: 0,
                pws_after_bytes: 0,
                pws_paired: 0,
                bound_root_exited: false,
                cancelled_by_stop: false,
                short_summary: "无法枚举可见窗口（EnumWindows 失败），已安全跳过".to_string(),
            });
        }
        Ok(wins) => {
            let mut blocking_by_pid: BTreeMap<u32, usize> = BTreeMap::new();
            for w in wins {
                if is_blocking_visible_window(&w) {
                    *blocking_by_pid.entry(w.pid).or_insert(0) += 1;
                }
            }
            if !blocking_by_pid.is_empty() {
                let details: Vec<String> = blocking_by_pid
                    .iter()
                    .map(|(pid, cnt)| format!("PID={pid}({cnt} 个可见窗口)"))
                    .collect();
                header_lines.push(format!(
                    "门禁结果: 已跳过全部回收 —— 检测到可见窗口（{}）。仅在主程序所有可见窗口已隐藏时允许回收，未触碰任何进程。",
                    details.join("、")
                ));
                for c in &candidates {
                    skipped.push(TrimSkip {
                        pid: c.pid,
                        name: WEBVIEW2_EXE.to_string(),
                        reason: "主程序或界面窗口当前可见，按保护规则跳过".to_string(),
                    });
                }
                let report = render_trim_report(
                    header_lines,
                    &trimmed,
                    &skipped,
                    &perm_errors,
                    excluded_other_apps,
                    excluded_orphans,
                );
                return Ok(TrimExecutionOutcome {
                    report,
                    kind: TrimOutcomeKind::BlockedVisibleWindow,
                    trimmed_count: 0,
                    pws_before_bytes: 0,
                    pws_after_bytes: 0,
                    pws_paired: 0,
                    bound_root_exited: false,
                    cancelled_by_stop: false,
                    short_summary: "检测到可见窗口，已取消本次回收".to_string(),
                });
            }
        }
    }

    header_lines.push(format!(
        "门禁结果: 通过（已登记唯一主程序 PID={} 位于当前会话 S{self_session}，全部可见窗口已隐藏；初筛候选 {} 个）",
        unique_root.pid,
        candidates.len()
    ));

    let mut bound_root_exited = false;
    let mut cancelled_by_visible_window = false;
    let mut cancelled_by_stop = false;
    let mut enum_failed_midway = false;

    // 门禁 4：逐个候选进程执行句柄绑定二次核实 + 一次性 EmptyWorkingSet 回收。
    for (cand_idx, cand) in candidates.iter().enumerate() {
        // 4.0 每处理一个候选前先检查外部取消（停止指令或绑定主进程退出）。
        if let Some(reason) = cancel_check() {
            let reason_text = match reason {
                TrimCancelReason::StopRequested => {
                    cancelled_by_stop = true;
                    "收到停止指令，已立即中止剩余候选回收"
                }
                TrimCancelReason::BoundProcessExited => {
                    bound_root_exited = true;
                    "绑定的管家主进程已退出，已立即中止剩余候选回收"
                }
            };
            for rem in &candidates[cand_idx..] {
                skipped.push(TrimSkip {
                    pid: rem.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: reason_text.to_string(),
                });
            }
            break;
        }

        let chain_desc = format_chain(&cand.chain);

        // 4.1 二次核实整条父进程链（从根主程序到直接父进程）仍然存活且未发生 PID 复用，
        //     并保持祖先句柄至当前候选回收结束以防回收窗口内 PID 复用。
        let mut ancestor_handles: Vec<Box<dyn ProcessHandle>> =
            Vec::with_capacity(cand.chain.len().saturating_sub(1));
        let mut chain_ok = true;
        let mut abort_entire_batch = false;
        let mut abort_batch_reason = String::new();
        for (idx, ancestor) in cand.chain[..cand.chain.len() - 1].iter().enumerate() {
            let h = match os.open_process_for_query(ancestor.pid) {
                Ok(h) => h,
                Err(TrimOsError::ProcessExited) => {
                    let msg = format!(
                        "二次核实失败：祖先进程 {}({}) 已退出",
                        ancestor.name, ancestor.pid
                    );
                    skipped.push(TrimSkip {
                        pid: cand.pid,
                        name: WEBVIEW2_EXE.to_string(),
                        reason: msg.clone(),
                    });
                    if idx == 0 {
                        bound_root_exited = true;
                        abort_entire_batch = true;
                        abort_batch_reason = format!("{msg}，已中止剩余候选回收");
                    }
                    chain_ok = false;
                    break;
                }
                Err(TrimOsError::AccessDenied(code)) => {
                    perm_errors.push(TrimErrorRecord {
                        pid: cand.pid,
                        name: WEBVIEW2_EXE.to_string(),
                        reason: format!(
                            "二次核实祖先进程 {}({}) 权限不足 (Win32 error {code})",
                            ancestor.name, ancestor.pid
                        ),
                    });
                    chain_ok = false;
                    break;
                }
                Err(e) => {
                    skipped.push(TrimSkip {
                        pid: cand.pid,
                        name: WEBVIEW2_EXE.to_string(),
                        reason: format!(
                            "二次核实祖先进程 {}({}) 失败：{}",
                            ancestor.name,
                            ancestor.pid,
                            e.describe()
                        ),
                    });
                    chain_ok = false;
                    break;
                }
            };

            if !h.is_alive().unwrap_or(false) {
                let msg = format!(
                    "二次核实失败：祖先进程 {}({}) 已退出（僵尸句柄拦截）",
                    ancestor.name, ancestor.pid
                );
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: msg.clone(),
                });
                if idx == 0 {
                    bound_root_exited = true;
                    abort_entire_batch = true;
                    abort_batch_reason = format!("{msg}，已中止剩余候选回收");
                }
                chain_ok = false;
                break;
            }

            let ct_match = h
                .query_create_time_100ns()
                .is_ok_and(|ct| ct == ancestor.create_time_100ns);
            if !ct_match {
                let msg = format!(
                    "二次核实拦截 PID 复用：祖先进程 {}({}) 启动时间已变化或不可读",
                    ancestor.name, ancestor.pid
                );
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: msg.clone(),
                });
                if idx == 0 {
                    bound_root_exited = true;
                    abort_entire_batch = true;
                    abort_batch_reason = format!("{msg}，已中止剩余候选回收");
                }
                chain_ok = false;
                break;
            }
            let path_match = h
                .query_image_path()
                .is_ok_and(|p| paths_equal_ci(&p, &ancestor.exe_path));
            if !path_match {
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!(
                        "二次核实失败：祖先进程 {}({}) 镜像路径已变化或不可读",
                        ancestor.name, ancestor.pid
                    ),
                });
                if idx == 0 {
                    bound_root_exited = true;
                    abort_entire_batch = true;
                    abort_batch_reason = "根主程序镜像路径已变化，已中止剩余候选回收".to_string();
                }
                chain_ok = false;
                break;
            }
            let sess_match = h.query_session_id().is_ok_and(|s| s == self_session);
            if !sess_match {
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!(
                        "二次核实失败：祖先进程 {}({}) 会话不匹配",
                        ancestor.name, ancestor.pid
                    ),
                });
                chain_ok = false;
                break;
            }
            // 中间 WebView2 节点额外校验句柄绑定父 PID，确保链路完全未漂移。
            if idx > 0 {
                let ppid_match = h
                    .query_parent_pid()
                    .is_ok_and(|ppid| ppid == ancestor.parent_pid);
                if !ppid_match {
                    skipped.push(TrimSkip {
                        pid: cand.pid,
                        name: WEBVIEW2_EXE.to_string(),
                        reason: format!(
                            "二次核实失败：中间进程 {}({}) 父进程 PID 不一致",
                            ancestor.name, ancestor.pid
                        ),
                    });
                    chain_ok = false;
                    break;
                }
            }
            ancestor_handles.push(h);
        }
        if abort_entire_batch {
            for rem in &candidates[cand_idx + 1..] {
                skipped.push(TrimSkip {
                    pid: rem.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: abort_batch_reason.clone(),
                });
            }
            break;
        }
        if !chain_ok {
            continue;
        }

        // 4.2 回收前瞬间再次确认主程序与全部候选 WebView2 无可见窗口（任一出现可见窗或枚举失败立即中止整批）。
        match os.list_top_level_windows(&win_check_pids) {
            Ok(wins) if wins.iter().any(is_blocking_visible_window) => {
                cancelled_by_visible_window = true;
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: "二次核实时检测到可见窗口已显示，已中止本次回收".to_string(),
                });
                for rem in &candidates[cand_idx + 1..] {
                    skipped.push(TrimSkip {
                        pid: rem.pid,
                        name: WEBVIEW2_EXE.to_string(),
                        reason: "二次核实时检测到可见窗口已显示，已中止剩余候选回收".to_string(),
                    });
                }
                break;
            }
            Err(err) => {
                enum_failed_midway = true;
                let msg = format!("二次核实窗口状态失败（{err:#}），已中止本轮回收");
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: msg.clone(),
                });
                for rem in &candidates[cand_idx + 1..] {
                    skipped.push(TrimSkip {
                        pid: rem.pid,
                        name: WEBVIEW2_EXE.to_string(),
                        reason: msg.clone(),
                    });
                }
                break;
            }
            Ok(_) => {}
        }

        // 4.3 以最小权限打开候选进程句柄，并在该句柄本身完成身份二次核实（彻底消除 PID 复用 TOCTOU）。
        let handle = match os.open_process_for_trim(cand.pid) {
            Ok(h) => h,
            Err(TrimOsError::ProcessExited) => {
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: "打开前进程已退出".to_string(),
                });
                continue;
            }
            Err(TrimOsError::AccessDenied(code)) => {
                perm_errors.push(TrimErrorRecord {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!("OpenProcess 权限不足 (Win32 error {code})"),
                });
                continue;
            }
            Err(e) => {
                perm_errors.push(TrimErrorRecord {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!("OpenProcess 失败：{}", e.describe()),
                });
                continue;
            }
        };

        if !handle.is_alive().unwrap_or(false) {
            skipped.push(TrimSkip {
                pid: cand.pid,
                name: WEBVIEW2_EXE.to_string(),
                reason: "句柄二次核实发现进程已退出（僵尸句柄拦截）".to_string(),
            });
            continue;
        }

        let actual_ct = match handle.query_create_time_100ns() {
            Ok(ct) => ct,
            Err(e) => {
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!("句柄二次核实启动时间失败：{}", e.describe()),
                });
                continue;
            }
        };
        if actual_ct != cand.create_time_100ns {
            skipped.push(TrimSkip {
                pid: cand.pid,
                name: WEBVIEW2_EXE.to_string(),
                reason: "句柄二次核实发现创建时间变化，已拦截 PID 复用".to_string(),
            });
            continue;
        }

        let actual_path = match handle.query_image_path() {
            Ok(p) => p,
            Err(e) => {
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!("句柄二次核实镜像路径失败：{}", e.describe()),
                });
                continue;
            }
        };
        if !paths_equal_ci(&actual_path, &cand.exe_path)
            || !is_legitimate_webview2_path(&actual_path, &target.canonical_dir)
            || is_core_or_protected_exe_name(&actual_path.to_string_lossy())
        {
            skipped.push(TrimSkip {
                pid: cand.pid,
                name: WEBVIEW2_EXE.to_string(),
                reason: "句柄二次核实镜像路径不一致或不满足 WebView2 白名单".to_string(),
            });
            continue;
        }

        let actual_ppid = match handle.query_parent_pid() {
            Ok(ppid) => ppid,
            Err(e) => {
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!("句柄二次核实父进程 PID 失败：{}", e.describe()),
                });
                continue;
            }
        };
        if actual_ppid != cand.parent_pid {
            skipped.push(TrimSkip {
                pid: cand.pid,
                name: WEBVIEW2_EXE.to_string(),
                reason: format!(
                    "句柄二次核实父进程 PID 变化（期望 {}，实际 {actual_ppid}），已拦截",
                    cand.parent_pid
                ),
            });
            continue;
        }

        let actual_sess = match handle.query_session_id() {
            Ok(s) => s,
            Err(e) => {
                skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!("句柄二次核实会话 ID 失败：{}", e.describe()),
                });
                continue;
            }
        };
        if actual_sess != self_session {
            skipped.push(TrimSkip {
                pid: cand.pid,
                name: WEBVIEW2_EXE.to_string(),
                reason: format!(
                    "句柄二次核实会话不一致（期望 S{self_session}，实际 S{actual_sess}）"
                ),
            });
            continue;
        }

        // 执行 EmptyWorkingSet 前最后一次检查取消信号。
        if let Some(reason) = cancel_check() {
            let reason_text = match reason {
                TrimCancelReason::StopRequested => {
                    cancelled_by_stop = true;
                    "收到停止指令，已取消执行 EmptyWorkingSet"
                }
                TrimCancelReason::BoundProcessExited => {
                    bound_root_exited = true;
                    "绑定的管家主进程已退出，已取消执行 EmptyWorkingSet"
                }
            };
            for rem in &candidates[cand_idx..] {
                skipped.push(TrimSkip {
                    pid: rem.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: reason_text.to_string(),
                });
            }
            break;
        }

        // 4.4 记录回收前内存 -> 执行安全 EmptyWorkingSet -> 记录回收后内存。
        let before = {
            let live = handle.query_memory();
            if live.source == MemoryMetricKind::Unavailable {
                cand.snapshot_mem
            } else {
                live
            }
        };

        if let Err(err) = handle.empty_working_set() {
            match err {
                TrimOsError::ProcessExited => skipped.push(TrimSkip {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: "执行工作集回收时进程已退出".to_string(),
                }),
                TrimOsError::AccessDenied(code) => perm_errors.push(TrimErrorRecord {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!("EmptyWorkingSet 权限不足 (Win32 error {code})"),
                }),
                other => perm_errors.push(TrimErrorRecord {
                    pid: cand.pid,
                    name: WEBVIEW2_EXE.to_string(),
                    reason: format!("EmptyWorkingSet 执行失败：{}", other.describe()),
                }),
            }
            continue;
        }

        let after = handle.query_memory();
        drop(ancestor_handles);
        trimmed.push(TrimSuccess {
            pid: cand.pid,
            chain_desc,
            before,
            after,
        });
    }

    let mut pws_before_bytes = 0u64;
    let mut pws_after_bytes = 0u64;
    let mut pws_paired = 0usize;
    for item in &trimmed {
        if let (Some(b), Some(a)) = (
            item.before.private_working_set_bytes,
            item.after.private_working_set_bytes,
        ) {
            pws_before_bytes = pws_before_bytes.saturating_add(b);
            pws_after_bytes = pws_after_bytes.saturating_add(a);
            pws_paired += 1;
        }
    }

    let kind = if bound_root_exited {
        TrimOutcomeKind::BoundRootExited
    } else if cancelled_by_stop {
        TrimOutcomeKind::CancelledByStop
    } else if cancelled_by_visible_window && trimmed.is_empty() {
        TrimOutcomeKind::BlockedVisibleWindow
    } else if enum_failed_midway && trimmed.is_empty() {
        TrimOutcomeKind::BlockedEnumError
    } else if !trimmed.is_empty() {
        TrimOutcomeKind::Trimmed
    } else {
        TrimOutcomeKind::NoCandidates
    };

    let short_summary = if !trimmed.is_empty() {
        if pws_paired > 0 {
            format!(
                "已回收 {} 个 WebView2 进程，私有工作集 {} -> {}（{}）",
                trimmed.len(),
                format_bytes(pws_before_bytes),
                format_bytes(pws_after_bytes),
                format_signed_byte_delta(pws_before_bytes, pws_after_bytes)
            )
        } else {
            format!("已回收 {} 个 WebView2 进程", trimmed.len())
        }
    } else if bound_root_exited {
        "绑定的管家主进程已退出".to_string()
    } else if cancelled_by_stop {
        "收到停止指令，已取消回收".to_string()
    } else if cancelled_by_visible_window {
        "检测到可见窗口，已中止回收".to_string()
    } else if !perm_errors.is_empty() {
        format!("本次回收遇 {} 项权限/执行错误", perm_errors.len())
    } else {
        "当前无可回收的管家 WebView2 子进程".to_string()
    };

    let report = render_trim_report(
        header_lines,
        &trimmed,
        &skipped,
        &perm_errors,
        excluded_other_apps,
        excluded_orphans,
    );

    Ok(TrimExecutionOutcome {
        report,
        kind,
        trimmed_count: trimmed.len(),
        pws_before_bytes,
        pws_after_bytes,
        pws_paired,
        bound_root_exited,
        cancelled_by_stop,
        short_summary,
    })
}

fn render_trim_report(
    mut lines: Vec<String>,
    trimmed: &[TrimSuccess],
    skipped: &[TrimSkip],
    perm_errors: &[TrimErrorRecord],
    excluded_other_apps: usize,
    excluded_orphans: usize,
) -> String {
    lines.push(String::new());
    lines.push(format!(
        "【一、回收结果汇总】成功回收 {} 个 | 已跳过 {} 个 | 权限/执行错误 {} 个 | 已排除其他应用 WebView2 {} 个（孤儿 {} 个）",
        trimmed.len(),
        skipped.len(),
        perm_errors.len(),
        excluded_other_apps,
        excluded_orphans
    ));

    let mut pws_before_sum = 0u64;
    let mut pws_after_sum = 0u64;
    let mut pws_paired = 0usize;
    let mut ws_before_sum = 0u64;
    let mut ws_after_sum = 0u64;
    let mut ws_paired = 0usize;

    for item in trimmed {
        if let (Some(b), Some(a)) = (
            item.before.private_working_set_bytes,
            item.after.private_working_set_bytes,
        ) {
            pws_before_sum = pws_before_sum.saturating_add(b);
            pws_after_sum = pws_after_sum.saturating_add(a);
            pws_paired += 1;
        }
        if let (Some(b), Some(a)) = (item.before.working_set_bytes, item.after.working_set_bytes) {
            ws_before_sum = ws_before_sum.saturating_add(b);
            ws_after_sum = ws_after_sum.saturating_add(a);
            ws_paired += 1;
        }
    }

    if !trimmed.is_empty() {
        if pws_paired > 0 {
            lines.push(format!(
                "• 私有工作集对比（{pws_paired}/{} 项可对比）: {} -> {}（变化 {}）",
                trimmed.len(),
                format_bytes(pws_before_sum),
                format_bytes(pws_after_sum),
                format_signed_byte_delta(pws_before_sum, pws_after_sum)
            ));
        }
        if ws_paired > 0 {
            lines.push(format!(
                "• 总工作集对比（{ws_paired}/{} 项可对比，含共享页）: {} -> {}（变化 {}）",
                trimmed.len(),
                format_bytes(ws_before_sum),
                format_bytes(ws_after_sum),
                format_signed_byte_delta(ws_before_sum, ws_after_sum)
            ));
        }
        if pws_paired == 0 && ws_paired == 0 {
            lines.push("• 回收前后内存对比: 未知（无法读取回收前后工作集数值）".to_string());
        }
    }

    lines.push(String::new());
    lines.push("【二、已执行回收明细】".to_string());
    if trimmed.is_empty() {
        lines.push("- 本次未对任何进程执行工作集回收。".to_string());
    } else {
        for item in trimmed {
            let mem_delta = match (
                item.before.private_working_set_bytes,
                item.after.private_working_set_bytes,
            ) {
                (Some(b), Some(a)) => format!(
                    "私有工作集 {} -> {}（{}）",
                    format_bytes(b),
                    format_bytes(a),
                    format_signed_byte_delta(b, a)
                ),
                _ => match (item.before.working_set_bytes, item.after.working_set_bytes) {
                    (Some(b), Some(a)) => format!(
                        "总工作集 {} -> {}（{}，私有工作集不可读）",
                        format_bytes(b),
                        format_bytes(a),
                        format_signed_byte_delta(b, a)
                    ),
                    _ => "内存前后数值未知".to_string(),
                },
            };
            lines.push(format!(
                "- PID={} | {mem_delta}\n  父子链: {}",
                item.pid, item.chain_desc
            ));
        }
    }

    if !skipped.is_empty() {
        lines.push(String::new());
        lines.push("【三、已跳过项】".to_string());
        for s in skipped {
            lines.push(format!("- {} (PID={}): {}", s.name, s.pid, s.reason));
        }
    }

    if !perm_errors.is_empty() {
        lines.push(String::new());
        lines.push("【四、权限与执行错误】".to_string());
        for e in perm_errors {
            lines.push(format!("- {} (PID={}): {}", e.name, e.pid, e.reason));
        }
    }

    lines.join("\n")
}
