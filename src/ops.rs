//! 高层操作编排：状态探测、应用全部补丁 (A1+A2+A3+B1/B2+局域网互联修复)、一键完整还原与配置持久化。

use crate::config::{ServiceConfig, ServiceMode, SlimmerConfig, UiConfig};
use crate::infra::{backup, process, service_suspend};
use crate::patches::services::MicontHealth;
use crate::patches::{background_opt, continuity, osd_quiet, services, web_a1, web_a2, wpf_a3};
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub mod runtime;
pub mod upgrade;

pub use runtime::auto_trim::{
    AutoTrimStatusView, DEFAULT_STABLE_HIDDEN_SECS, GUI_WATCHER_FLAG, WatcherSpawnKind,
};

const APPLIED_CONFIG_NAME: &str = "applied_config.json";

const ALL_SERVICE_RESIDENT_PROCESSES: &[&str] = &[
    "XiaomiPCManager.exe",
    "XiaomiPcHost.exe",
    "MiSmartShareHost.exe",
    "MiSmartShareDevice.exe",
    "MiSmartShareHandoff.exe",
    "handoff_svc.exe",
    "dist_service.exe",
    "DistributedService.exe",
    "distfile.exe",
    "SambaServer.exe",
    "MiPCAudio.exe",
    "MiPlayCastService.exe",
    "MAFSvr.exe",
    "MiDistributedCameraBroker.exe",
    "MiDistributedCameraBroker32.exe",
    "mistreamservice.exe",
    "XaAppStore.exe",
    "PcyybAssistant.exe",
    "AndrowsInstaller.exe",
    "OSDLauncher.exe",
    "OSDUtility.exe",
    "FixServiceTool.exe",
    "MissingDlls.exe",
    "MissingDlls_x86.exe",
];

fn push_unique_proc(names: &mut Vec<&'static str>, exe: &'static str) {
    if process::is_never_kill_process(exe) {
        return;
    }
    if !names
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(exe))
    {
        names.push(exe);
    }
}

pub(crate) fn resident_process_names_for(
    cfg: &SlimmerConfig,
    prev_cfg: Option<&SlimmerConfig>,
) -> Vec<&'static str> {
    let mut names = Vec::new();
    for item in std::iter::once(cfg).chain(prev_cfg) {
        let s = &item.services;
        if item.ui != UiConfig::all_keep()
            || s.cleaner_boost.is_active()
            || s.net_protect.is_active()
            || s.app_store_bundle.is_active()
            || s.aux_plugins_task.is_active()
            || s.anti_resurrect.is_active()
            || s.osd == ServiceMode::RemoveB2
            || s.has_b2_win_services()
        {
            push_unique_proc(&mut names, "XiaomiPCManager.exe");
        }
        // 插件宿主 XiaomiPcHost.exe 会加载 Plugins\*.dll 并持续占用 Plugins\data\rubbish.db；
        // 注意绝不可包含核心互联进程 XiaomiHost.exe（已由 process::NEVER_KILL_PROCESSES 硬拦截），
        // 也绝不可包含独立服务进程 MiRemoteDeskService.exe / AIService.exe / AIBroker.exe。
        if s.cleaner_boost.is_active()
            || s.net_protect.is_active()
            || s.aux_plugins_task.is_active()
            || item.background_opt.disable_pchost
            || item.background_opt.disable_gesture
        {
            push_unique_proc(&mut names, "XiaomiPcHost.exe");
        }
        if s.aux_plugins_task.is_active() {
            push_unique_proc(&mut names, "MissingDlls.exe");
            push_unique_proc(&mut names, "MissingDlls_x86.exe");
        }
        if s.app_store_bundle.is_active() {
            push_unique_proc(&mut names, "XaAppStore.exe");
            push_unique_proc(&mut names, "PcyybAssistant.exe");
            push_unique_proc(&mut names, "AndrowsInstaller.exe");
        }
        if s.audio_cast.is_active() {
            push_unique_proc(&mut names, "MiPCAudio.exe");
            push_unique_proc(&mut names, "MiPlayCastService.exe");
            push_unique_proc(&mut names, "MAFSvr.exe");
        }
        if s.camera_stream.is_active() {
            push_unique_proc(&mut names, "MiDistributedCameraBroker.exe");
            push_unique_proc(&mut names, "MiDistributedCameraBroker32.exe");
            push_unique_proc(&mut names, "mistreamservice.exe");
        }
        if s.dist_handoff.is_active() {
            push_unique_proc(&mut names, "MiSmartShareHandoff.exe");
            push_unique_proc(&mut names, "handoff_svc.exe");
            push_unique_proc(&mut names, "dist_service.exe");
            push_unique_proc(&mut names, "DistributedService.exe");
            push_unique_proc(&mut names, "distfile.exe");
            push_unique_proc(&mut names, "SambaServer.exe");
        }
        if s.osd.is_active() {
            push_unique_proc(&mut names, "OSDLauncher.exe");
            push_unique_proc(&mut names, "OSDUtility.exe");
        }
        if s.anti_resurrect.is_active() {
            push_unique_proc(&mut names, "FixServiceTool.exe");
        }
        if s.disk_cleanup == ServiceMode::RemoveB2 {
            push_unique_proc(&mut names, "MiService2_Setup.exe");
            push_unique_proc(&mut names, "windowsdesktop-runtime-8.0.29-win-x64.exe");
        }
        if s.has_b2_win_services() {
            push_unique_proc(&mut names, "MiSmartShareHost.exe");
            push_unique_proc(&mut names, "MiSmartShareDevice.exe");
        }
    }
    names
}

/// 应用配置时的进程/服务解锁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApplyProcessMode {
    /// 不强制结束进程（仅按既有逻辑请求关闭可见主窗口，或在 `no_kill=true` 时不触碰窗口）。
    #[default]
    KeepRunning,
    /// 旧保护模式（CLI `--kill-resident` / GUI「仅结束非互联进程」）：
    /// 仅结束当前版本目录内受控非核心驻留进程，严格跳过 `NEVER_KILL_PROCESSES` 且不停止核心服务。
    KillResidentProtected,
    /// 显式全部结束模式（CLI `--kill-all` / GUI「结束全部管家进程并继续」）：
    /// 仅限已登记验签的当前版本目录子树内匹配服务与全部管家进程（含 `XiaomiHost`、托盘、插件、
    /// 剪贴板、投屏、OSD 及版本目录内管家服务等；会暂时中断设备互联，完成后无论成败均按配置恢复应恢复的服务），
    /// 绝不按进程名全局杀或触碰独立 `MiService` / `MiDeviceService`、系统进程及外部程序。
    KillAllInVersionDir,
}

/// 目标版本目录内运行中进程与服务的只读探测结果（供 GUI 弹窗与状态提示展示）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionRuntimeTargets {
    pub version_dir: PathBuf,
    /// 当前版本目录子树内全部正在运行的进程文件名（含旧保护名单进程如 `XiaomiHost.exe` / `XiaomiService.exe`）。
    pub all_processes: Vec<String>,
    /// 其中属于旧保护名单（核心互联/服务宿主）的进程文件名。
    pub protected_processes: Vec<String>,
    /// 其中属于旧 `--kill-resident` 保护模式可结束的与本轮配置相关的非核心进程文件名。
    pub resident_processes: Vec<String>,
    /// 当前版本目录子树内正在运行的匹配 Windows 服务名（不含目录外 `MiService` / `MiDeviceService`）。
    pub running_services: Vec<String>,
}

impl VersionRuntimeTargets {
    pub fn is_empty(&self) -> bool {
        self.all_processes.is_empty() && self.running_services.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct InstallStatus {
    pub files_only: bool,
    pub upgrade_required: bool,
    pub isolated_vault: bool,
    pub partial_recovery_available: bool,
    pub vault_warning: Option<String>,
    pub version_dir: PathBuf,
    pub version_name: String,
    pub older_versions: Vec<String>,
    pub a1_active: bool,
    pub a2_active: bool,
    pub a3_active: bool,
    pub b1_b2_active: bool,
    pub background_opt_active: bool,
    pub osd_quiet_supported: bool,
    pub osd_quiet_hint: String,
    pub continuity_active: bool,
    pub continuity_summary: String,
    pub continuity_race_detected: bool,
    pub vaulted_items: usize,
    pub micont_health: MicontHealth,
    pub resident_processes: Vec<String>,
    pub all_running_processes: Vec<String>,
    pub running_subtree_services: Vec<String>,
    pub applied_config: Option<SlimmerConfig>,
}

/// 评估当前目录是否支持「OSD 静默等待」模式，并返回面向用户的准确中文提示。
/// 先检查跨版本升级与半移入修复门禁，再委托 `osd_quiet::probe_support` 执行全量只读安全门禁核验。
pub fn check_osd_quiet_support(
    version_dir: &Path,
    files_only: bool,
    upgrade_required: bool,
    partial_recovery_available: bool,
) -> (bool, String) {
    if upgrade_required {
        return (
            false,
            "检测到跨版本保险箱，请先在「升级助手」完成核对后再配置 OSD 静默等待。".into(),
        );
    }
    if partial_recovery_available {
        return (
            false,
            "检测到待修复的 Plugins\\data 半移入状态，请先完成无损修复后再配置 OSD 静默等待。"
                .into(),
        );
    }
    let existing_osd = match background_opt::load_state_checked(version_dir) {
        Ok(Some(st)) => st.osd_quiet,
        Ok(None) => None,
        Err(err) if !crate::elevate::is_elevated() && is_permission_denied_err(&err) => None,
        Err(_) => {
            return (
                false,
                "后台优化状态文件校验失败，请先核对「日志与保险箱」恢复提示。".into(),
            );
        }
    };
    let support = osd_quiet::probe_support(version_dir, files_only, existing_osd.as_ref());
    (support.supported, support.hint)
}

fn applied_config_path(version_dir: &Path) -> PathBuf {
    backup::vault_root_for(version_dir).join(APPLIED_CONFIG_NAME)
}

fn read_saved_config(dir: &Path) -> Result<Option<SlimmerConfig>> {
    let path = backup::safe_join_under(&backup::vault_root_for(dir), APPLIED_CONFIG_NAME)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    SlimmerConfig::load_from_file(&path)
        .with_context(|| format!("读取已应用配置失败，请核对 {}", path.display()))
        .map(Some)
}

fn resolve_operation_dir(
    override_dir: Option<&Path>,
    offline: bool,
) -> Result<(PathBuf, Vec<PathBuf>)> {
    if offline {
        let dir =
            std::path::absolute(override_dir.context("离线模式必须用 --dir 指定副本的版本目录")?)?;
        if !dir.join("dist").is_dir() && !dir.join("XiaomiPCManager.exe").is_file() {
            bail!(
                "离线模式请直接选择包含 dist 或 XiaomiPCManager.exe 的版本副本目录，不能选择产品根目录"
            )
        }
    }
    process::resolve_version_dir(override_dir)
}

pub fn detect_status(override_dir: Option<&Path>) -> Result<InstallStatus> {
    let (version_dir, older_dirs) = process::resolve_version_dir(override_dir)?;
    let version_name = version_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();
    let older_versions = older_dirs
        .iter()
        .filter_map(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
        })
        .collect();

    let service_state = services::load_state_checked(&version_dir);
    let opt_state = background_opt::load_state_checked(&version_dir);
    let foreign = upgrade::foreign_source(
        &version_dir,
        service_state.as_ref().ok().and_then(Option::as_ref),
        opt_state.as_ref().ok().and_then(Option::as_ref),
    )?;
    let upgrade_required = foreign.is_some();
    let mut warnings = Vec::new();
    if !process::is_supported_version(&version_name) {
        warnings.push(format!(
            "当前目录版本 {version_name} 不在受支持范围（仅支持 {}），已禁止应用精简。",
            process::SUPPORTED_VERSIONS.join(" / ")
        ));
    }
    if let Some(old) = foreign {
        warnings.push(format!("检测到跨版本保险箱 {old} → {version_name}。已暂停写入，先到「升级助手」检查，或运行 upgrade check。"));
    } else if let Ok(Some(state)) = &service_state {
        if !state.awaiting_reboot.is_empty() {
            warnings.push(format!(
                "待重启后再次还原核验的服务：{}",
                state.awaiting_reboot.join(", ")
            ));
        }
        if state.has_purged_history() {
            warnings.push(format!(
                "历史永久清理 {} 项，无法从保险箱还原。",
                state.purged_old_versions.len() + state.purged_version_paths.len()
            ));
        }
    }
    let (background_opt_active, opt_vaulted_items) = match &opt_state {
        _ if upgrade_required => (false, 0),
        Ok(Some(st)) => (!st.is_empty(), st.isolated_files.len()),
        Ok(None) => (false, 0),
        Err(_) => (true, 0),
    };
    let (b1_b2_active, vaulted_items) = match service_state {
        _ if upgrade_required => (false, 0),
        Ok(Some(svc_state)) => (
            // 仅剩还原后的重启复核记录时，保留恢复提示，避免把它显示为已启用精简。
            svc_state.total_items() > svc_state.awaiting_reboot.len(),
            svc_state.vaulted_version_paths.len()
                + svc_state.vaulted_old_versions.len()
                + opt_vaulted_items,
        ),
        Ok(None) => (false, opt_vaulted_items),
        Err(_) => {
            let disk_items = services::count_vault_disk_items(&version_dir);
            (true, disk_items)
        }
    };

    let applied_config = if upgrade_required {
        None
    } else {
        read_saved_config(&version_dir)?
    };
    let files_only = applied_config.as_ref().is_some_and(|cfg| cfg.files_only)
        || process::require_install(&version_dir, false).is_err();
    let mut partial_recovery_available = false;
    if !upgrade_required && let Err(err) = services::preflight_revert(&version_dir) {
        match services::inspect_partial_vault_recovery(&version_dir, files_only) {
            Ok(Some(plan)) => {
                partial_recovery_available = true;
                warnings.push(format!(
                    "检测到旧版中断遗留的 Plugins\\data 半移入状态（确认码 {}，需补回 {} 项缺失静态文件、保留 {} 项已校验现用文件，其余 {} 项已登记备份不受影响）。\n请在 GUI 日志页点击下方「预览修复」核对明细后再点击「确认修复」执行无损修复，或运行 BetterMiPC_CLI recover-partial-vault 核对；普通应用不会自动修复。",
                    plan.confirmation,
                    plan.restore_count(),
                    plan.keep_count(),
                    plan.registered_vault_count
                ));
            }
            Err(rec_err) => warnings.push(format!(
                "{err:#}\n⚠ 半移入无损修复校验未通过（已拒绝自动恢复并保留全部文件）：{rec_err:#}"
            )),
            Ok(None) => warnings.push(format!("{err:#}")),
        }
    }
    if !upgrade_required
        && !files_only
        && crate::elevate::is_elevated()
        && let Err(err) = services::preflight_revert_system(&version_dir, false)
    {
        warnings.push(format!("{err:#}"));
    }
    let vault_warning = (!warnings.is_empty()).then(|| warnings.join("\n"));
    let (osd_quiet_supported, osd_quiet_hint) = check_osd_quiet_support(
        &version_dir,
        files_only,
        upgrade_required,
        partial_recovery_available,
    );
    let (resident_processes, all_running_processes, running_subtree_services) = if !upgrade_required
        && !files_only
    {
        let all = process::list_all_running_in_dir(&version_dir).unwrap_or_default();
        let resident: Vec<String> = all
            .iter()
            .filter(|name| {
                !process::is_never_kill_process(name)
                    && ALL_SERVICE_RESIDENT_PROCESSES
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(name))
            })
            .cloned()
            .collect();
        let svcs = service_suspend::list_running_services_in_dir(&version_dir).unwrap_or_default();
        (resident, all, svcs)
    } else {
        (Vec::new(), Vec::new(), Vec::new())
    };
    let (continuity_active, continuity_summary, continuity_race_detected, micont_health) =
        if upgrade_required {
            (
                false,
                "跨版本，等待复核".into(),
                false,
                MicontHealth::Unknown("等待升级检查".into()),
            )
        } else if files_only {
            (
                false,
                "离线模式，未查询系统".into(),
                false,
                MicontHealth::Unknown("离线模式".into()),
            )
        } else {
            let st = continuity::detect_status(&version_dir);
            (
                st.service_configured && st.logon_task_installed,
                st.summary,
                st.boot_race_detected,
                services::detect_micont_health(),
            )
        };

    Ok(InstallStatus {
        files_only,
        upgrade_required,
        isolated_vault: backup::vault_root_for(&version_dir)
            == backup::isolated_vault_for(&version_dir),
        partial_recovery_available,
        vault_warning,
        a1_active: web_a1::is_applied(&version_dir),
        a2_active: web_a2::is_patched(&version_dir),
        a3_active: wpf_a3::is_patched(&version_dir),
        b1_b2_active,
        background_opt_active,
        osd_quiet_supported,
        osd_quiet_hint,
        continuity_active,
        continuity_summary,
        continuity_race_detected,
        vaulted_items,
        micont_health,
        resident_processes,
        all_running_processes,
        running_subtree_services,
        version_dir,
        version_name,
        older_versions,
        applied_config,
    })
}

fn lock_target(dir: &Path, files_only: bool, core: bool) -> Result<Option<backup::OperationLock>> {
    let lock = lock_scope(dir, files_only, core)?;
    upgrade::check_current(dir, Some(files_only))?;
    Ok(lock)
}

fn lock_scope(dir: &Path, files_only: bool, core: bool) -> Result<Option<backup::OperationLock>> {
    if files_only {
        process::require_copy(dir)?;
        return Ok(None);
    }
    let lock = backup::OperationLock::acquire_system()?;
    process::require_install(dir, core)?;
    Ok(Some(lock))
}

fn close_affected(dir: &Path, cfg: Option<&SlimmerConfig>, logs: &mut Vec<String>) -> Result<()> {
    let old = read_saved_config(dir)?;
    let mut names = Vec::new();
    for cfg in cfg.into_iter().chain(old.as_ref()) {
        let s = &cfg.services;
        if cfg.ui != UiConfig::all_keep()
            || s.osd == ServiceMode::RemoveB2
            || s.anti_resurrect.is_active()
            || s.cleaner_boost.is_active()
            || s.net_protect.is_active()
            || s.aux_plugins_task.is_active()
        {
            names.push("XiaomiPCManager");
        }
        if s.app_store_bundle.is_active() {
            names.push("XaAppStore");
        }
        if s.osd.is_active() {
            names.extend(["OSDLauncher", "OSDUtility"]);
        }
        if s.anti_resurrect.is_active() {
            names.push("FixServiceTool");
        }
        if s.audio_cast.is_active() {
            names.push("MiPCAudio");
        }
    }
    if !names.is_empty() {
        let count = process::close_windows(dir, &names)?;
        if count > 0 {
            logs.push(format!(
                "• 已请求关闭目标目录内的 {count} 个可见主窗口，已跳过隐藏托盘窗口"
            ));
        }
        if names.contains(&"XiaomiPCManager") {
            logs.push("• 管家可能仍驻留托盘。要加载新文件，请从托盘完整退出后再启动管家，或重启 Windows。".into());
        }
    }
    Ok(())
}

fn continuity_blocker(health: MicontHealth) -> Option<MicontHealth> {
    match health {
        MicontHealth::Missing
        | MicontHealth::MarkedForDelete { .. }
        | MicontHealth::PendingReboot { .. }
        | MicontHealth::Unknown(_) => Some(health),
        _ => None,
    }
}

pub fn detect_resident_processes(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
) -> Result<Vec<String>> {
    if cfg.files_only {
        return Ok(Vec::new());
    }
    let (version_dir, _) = resolve_operation_dir(override_dir, false)?;
    let prev = read_saved_config(&version_dir).ok().flatten();
    let names = resident_process_names_for(cfg, prev.as_ref());
    process::list_running_in_dir(&version_dir, &names)
}

/// 只读探测当前已登记验签版本目录内全部正在运行的进程（包含旧保护名单如 `XiaomiHost.exe` / `XiaomiService.exe`）
/// 与匹配路径的服务，供 GUI 在点击「应用到本机」时准确展示目标与互联中断警告。
pub fn detect_apply_running_targets(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
) -> Result<VersionRuntimeTargets> {
    if cfg.files_only {
        return Ok(VersionRuntimeTargets::default());
    }
    let (version_dir, _) = resolve_operation_dir(override_dir, false)?;
    process::require_install(&version_dir, false)?;
    detect_apply_running_targets_in_dir(&version_dir, cfg)
}

fn detect_apply_running_targets_in_dir(
    version_dir: &Path,
    cfg: &SlimmerConfig,
) -> Result<VersionRuntimeTargets> {
    let prev = read_saved_config(version_dir).ok().flatten();
    let resident_names = resident_process_names_for(cfg, prev.as_ref());
    let all_processes = process::list_all_running_in_dir(version_dir)?;
    let protected_processes: Vec<String> = all_processes
        .iter()
        .filter(|name| process::is_never_kill_process(name))
        .cloned()
        .collect();
    let resident_processes: Vec<String> = all_processes
        .iter()
        .filter(|name| {
            !process::is_never_kill_process(name)
                && resident_names.iter().any(|r| r.eq_ignore_ascii_case(name))
        })
        .cloned()
        .collect();
    let running_services =
        service_suspend::list_running_services_in_dir(version_dir).unwrap_or_default();
    Ok(VersionRuntimeTargets {
        version_dir: version_dir.to_path_buf(),
        all_processes,
        protected_processes,
        resident_processes,
        running_services,
    })
}

/// 供 GUI 在弹出“结束后台进程”确认窗之前先核对当前目录保险箱与版本归属，避免预检必然失败时误导结束进程。
pub fn preflight_vault_ready(override_dir: Option<&Path>, files_only: bool) -> Result<()> {
    let (version_dir, _) = resolve_operation_dir(override_dir, files_only)?;
    upgrade::check_current(&version_dir, Some(files_only))?;
    services::preflight_vault_and_state(&version_dir)
}

fn is_permission_denied_err(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|ioe| {
            ioe.kind() == std::io::ErrorKind::PermissionDenied || ioe.raw_os_error() == Some(5)
        })
    })
}

pub(crate) fn ensure_runtime_action_allowed(
    override_dir: Option<&Path>,
    files_only: bool,
) -> Result<PathBuf> {
    if files_only {
        bail!("离线副本模式不允许执行本机运行时扫描或内存回收，请切换到已登记的本机安装目录。");
    }
    let (version_dir, _) = resolve_operation_dir(override_dir, false)?;
    let ver_name = version_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if !process::is_supported_version(ver_name) {
        bail!(
            "当前目录版本 {ver_name} 不在受支持范围（仅支持 {}），已拒绝运行时操作。",
            process::SUPPORTED_VERSIONS.join(" / ")
        );
    }
    process::require_install(&version_dir, false)
        .context("仅允许对已登记且通过签名校验的本机安装路径执行运行时扫描或内存回收")?;
    let elevated = crate::elevate::is_elevated();
    if let Err(err) = upgrade::check_current(&version_dir, Some(false))
        && (elevated || !is_permission_denied_err(&err))
    {
        return Err(err);
    }
    if let Err(err) = services::preflight_vault_and_state(&version_dir)
        && (elevated || !is_permission_denied_err(&err))
    {
        return Err(err);
    }
    Ok(version_dir)
}

/// 只读扫描已登记本机安装路径下的运行时后台进程与资源占用（不修改系统、不杀进程）。
pub fn inspect_runtime(override_dir: Option<&Path>, files_only: bool) -> Result<String> {
    let version_dir = ensure_runtime_action_allowed(override_dir, files_only)?;
    runtime::inspect(&version_dir)
}

/// 仅由用户手动点击触发：对已登记本机安装路径下已隐藏的管家 WebView2 子进程执行一次工作集回收（绝不杀进程）。
pub fn trim_webview_runtime(override_dir: Option<&Path>, files_only: bool) -> Result<String> {
    let version_dir = ensure_runtime_action_allowed(override_dir, files_only)?;
    runtime::trim_webview(&version_dir)
}

/// 只读查询当前会话退托盘自动回收 WebView2 监听状态与真实内存占用。
pub fn auto_trim_status() -> AutoTrimStatusView {
    runtime::auto_trim::query_status()
}

/// 按需启动当前会话退托盘自动回收 WebView2 监听（先完整复核目标目录、签名、保险箱与状态门禁，绝不传未校验参数）。
pub fn start_auto_trim_watcher(
    override_dir: Option<&Path>,
    files_only: bool,
    kind: WatcherSpawnKind,
) -> Result<AutoTrimStatusView> {
    let _version_dir = ensure_runtime_action_allowed(override_dir, files_only)?;
    runtime::auto_trim::start_watcher(kind)
}

/// 快速安全停止当前会话中的退托盘自动回收 WebView2 监听并核实退出。
pub fn stop_auto_trim_watcher() -> Result<AutoTrimStatusView> {
    runtime::auto_trim::stop_watcher()
}

/// 显式按需后台监听进程入口（供 GUI `--auto-trim-webview-watch` 与 CLI `auto-trim watch` 复用）。
pub fn run_auto_trim_watcher_blocking(emit_handshake: bool) -> Result<()> {
    runtime::auto_trim::run_watcher_blocking(emit_handshake)
}

/// 只读预览旧版中断遗留的 `Plugins\data` 半移入无损恢复计划（不写入、不删除、不触发常规还原）。
pub fn preview_partial_vault_recovery(
    override_dir: Option<&Path>,
    files_only: bool,
) -> Result<Option<services::PartialVaultRecoveryPlan>> {
    let (version_dir, _) = resolve_operation_dir(override_dir, files_only)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    upgrade::check_current(&version_dir, Some(files_only))?;
    services::inspect_partial_vault_recovery(&version_dir, files_only)
}

/// 在用户显式二次确认后，仅执行已核验的 `Plugins\data` 半移入无损修复。
pub fn confirm_partial_vault_recovery(
    plan: &services::PartialVaultRecoveryPlan,
    files_only: bool,
) -> Result<Vec<String>> {
    if plan.files_only != files_only {
        bail!("当前离线/本机模式与预览计划不一致，请重新预览核对后再确认修复");
    }
    let (version_dir, _) = resolve_operation_dir(Some(&plan.version_dir), files_only)?;
    if version_dir != plan.version_dir {
        bail!("目标版本目录已发生变化，请重新预览核对后再确认修复");
    }
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    let _system = lock_target(&version_dir, files_only, false)?;
    services::execute_partial_vault_recovery(plan, files_only)
}

#[derive(Debug, Default)]
struct UnlockSessionDiagnostics {
    suspended_services: Vec<String>,
    uncertain_stop_services: Vec<String>,
    resurgent_service_notes: Vec<String>,
    service_stop_errors: Vec<String>,
    service_skipped_notes: Vec<String>,
    protected_process_skips: Vec<String>,
    terminated_processes: Vec<String>,
    remaining_processes: Vec<String>,
    process_kill_errors: Vec<String>,
    respawned_exes: Vec<String>,
}

impl UnlockSessionDiagnostics {
    fn record_terminated_unique(&mut self, names: impl IntoIterator<Item = String>) {
        for name in names {
            if !self
                .terminated_processes
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&name))
            {
                self.terminated_processes.push(name);
            }
        }
    }

    fn record_respawned_unique(&mut self, names: impl IntoIterator<Item = String>) {
        for name in names {
            if !self
                .respawned_exes
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&name))
            {
                self.respawned_exes.push(name);
            }
        }
    }

    fn is_respawned(&self, exe_name: &str) -> bool {
        self.respawned_exes
            .iter()
            .any(|n| n.eq_ignore_ascii_case(exe_name))
    }

    fn has_service_activity(&self) -> bool {
        !self.suspended_services.is_empty()
            || !self.uncertain_stop_services.is_empty()
            || !self.resurgent_service_notes.is_empty()
            || !self.service_stop_errors.is_empty()
    }
}

struct CapturedLockSnapshot {
    rm_section: String,
    running_before_restore: Vec<String>,
}

fn capture_lock_snapshot(
    version_dir: &Path,
    locked: &[(String, String)],
    files_only: bool,
) -> CapturedLockSnapshot {
    let rm_section = format_lock_holder_diagnostics(version_dir, locked, files_only);
    let running_before_restore = if files_only {
        Vec::new()
    } else {
        process::list_all_running_in_dir(version_dir).unwrap_or_default()
    };
    CapturedLockSnapshot {
        rm_section,
        running_before_restore,
    }
}

struct LockFailureContext<'a> {
    locked: &'a [(String, String)],
    snapshot: &'a CapturedLockSnapshot,
    files_only: bool,
    process_mode: ApplyProcessMode,
    op_label: &'a str,
    diag: &'a UnlockSessionDiagnostics,
    restore_report: Option<&'a service_suspend::ServiceRestoreReport>,
}

fn is_osd_b2_exe_rel(rel: &str) -> bool {
    let norm = rel.replace('/', "\\");
    norm.eq_ignore_ascii_case("OSDLauncher.exe") || norm.eq_ignore_ascii_case("OSDUtility.exe")
}

fn format_lock_holder_diagnostics(
    version_dir: &Path,
    locked_entries: &[(String, String)],
    files_only: bool,
) -> String {
    let mut full_paths = Vec::new();
    for (p, _) in locked_entries {
        let candidate = PathBuf::from(p);
        let full = if candidate.is_absolute() {
            candidate
        } else if let Ok(joined) = backup::safe_join_under(version_dir, p) {
            joined
        } else {
            continue;
        };
        if full.is_file() {
            full_paths.push(full);
        }
    }
    match process::query_file_lock_holders(&full_paths, (!files_only).then_some(version_dir)) {
        process::LockHolderDiagnostics::Found(holders) => {
            let lines = holders
                .iter()
                .map(|h| {
                    let svc = h
                        .service_name
                        .as_deref()
                        .map(|s| format!("，服务: {s}"))
                        .unwrap_or_default();
                    let loc = match (h.inside_target_dir, &h.image_path) {
                        (Some(true), Some(p)) => format!(" [当前版本目录内: {}]", p.display()),
                        (Some(false), Some(p)) => format!(" [目录外/外部程序: {}]", p.display()),
                        (None, Some(p)) => format!(" [{}]", p.display()),
                        _ => String::new(),
                    };
                    format!("  • {} (PID={}{svc}){loc}", h.app_name, h.pid)
                })
                .collect::<Vec<_>>()
                .join("\n");
            format!("\n实际占用进程（Restart Manager 只读诊断）：\n{lines}")
        }
        process::LockHolderDiagnostics::NoneReported => {
            "\n实际占用进程诊断：Restart Manager 未返回具体用户态占用进程（可能由目录句柄、内核/安全软件或瞬时句柄延迟释放引起）。".into()
        }
        process::LockHolderDiagnostics::Unavailable(reason) => {
            format!("\n实际占用进程诊断暂不可用（{reason}），未能确认具体锁持有者。")
        }
    }
}

fn build_lock_failure_message(ctx: &LockFailureContext<'_>) -> String {
    let details = ctx
        .locked
        .iter()
        .map(|(p, reason)| format!("- {p}: {reason}"))
        .collect::<Vec<_>>()
        .join("\n");

    let mut session_lines = Vec::new();
    if !ctx.diag.suspended_services.is_empty() {
        session_lines.push(format!(
            "本轮已临时停止的版本目录服务：{}",
            ctx.diag.suspended_services.join("、")
        ));
    }
    if !ctx.diag.uncertain_stop_services.is_empty() {
        session_lines.push(format!(
            "本轮已向 SCM 发出停止但状态未决的服务（已保留待恢复义务并保护进程）：{}",
            ctx.diag.uncertain_stop_services.join("、")
        ));
    }
    for note in &ctx.diag.resurgent_service_notes {
        session_lines.push(format!("SCM 复核停服记录：{note}"));
    }
    if !ctx.diag.terminated_processes.is_empty() {
        session_lines.push(format!(
            "本轮已结束的目标目录进程：{}",
            ctx.diag.terminated_processes.join("、")
        ));
    }
    if !ctx.diag.remaining_processes.is_empty() {
        session_lines.push(format!(
            "本轮终止后目录内仍未退出的目标：{}",
            ctx.diag.remaining_processes.join("、")
        ));
    }
    for note in &ctx.diag.service_skipped_notes {
        session_lines.push(format!("服务停服跳过说明：{note}"));
    }
    for note in &ctx.diag.protected_process_skips {
        session_lines.push(format!("SCM 服务进程排除跳过：{note}"));
    }
    for err in &ctx.diag.service_stop_errors {
        session_lines.push(format!("服务停服错误：{err}"));
    }
    for err in &ctx.diag.process_kill_errors {
        session_lines.push(format!("结束进程错误：{err}"));
    }
    if let Some(rep) = ctx.restore_report {
        session_lines.extend(rep.format_log_lines());
    }
    let session_section = if session_lines.is_empty() {
        String::new()
    } else {
        format!("\n\n本轮解锁与恢复记录：\n{}", session_lines.join("\n"))
    };

    let proc_hint = if ctx.snapshot.running_before_restore.is_empty() {
        String::new()
    } else {
        format!(
            "\n恢复服务前目标版本目录内仍在运行的进程（仅中止前运行观察，不等同于上述文件的实际锁持有者）：{}。",
            ctx.snapshot.running_before_restore.join("、")
        )
    };

    let action_hint = if ctx.files_only {
        "请先关闭占用上述副本文件的程序或释放文件句柄后重试（离线模式不会结束系统进程）。"
    } else {
        match ctx.process_mode {
            ApplyProcessMode::KeepRunning => {
                "请先关闭占用上述文件的进程，或在确认可能短暂中断互联后于 GUI 选择「结束全部管家进程并继续」/ 使用 apply --kill-all 后重试。"
            }
            ApplyProcessMode::KillResidentProtected => {
                "当前为旧保护模式（--kill-resident），已跳过 XiaomiHost.exe / XiaomiService 等核心进程；若上述文件被核心宿主占用，请改用「结束全部管家进程并继续」或 apply --kill-all 后重试。"
            }
            ApplyProcessMode::KillAllInVersionDir => {
                if ctx.restore_report.is_some_and(|r| !r.errors.is_empty()) {
                    "已尝试处理目录内匹配服务与非排除进程，且已尝试恢复临时停止的服务，但存在恢复失败项（详见上方「服务恢复失败」记录）；上述真实占用仍未释放，请依据上方实际占用进程与错误记录排查后重试。"
                } else if ctx
                    .restore_report
                    .is_some_and(|r| !r.skipped_unavailable.is_empty())
                {
                    "已尝试处理目录内匹配服务与非排除进程，部分待恢复服务因状态或路径变化已跳过（详见上方恢复记录）；上述真实占用仍未释放，请依据上方实际占用进程与错误记录排查后重试。"
                } else if ctx
                    .restore_report
                    .is_some_and(|r| !r.restarted.is_empty() || !r.already_running.is_empty())
                {
                    "已尝试处理当前版本目录内匹配服务与非排除进程，并已按恢复记录尝试恢复应恢复的服务；上述真实占用仍未释放，请依据上方实际占用进程与错误记录关闭外部占用程序/安全软件或重启 Windows 后重试。"
                } else {
                    "已尝试处理当前版本目录内匹配服务与非排除进程，上述真实占用仍未释放；请依据上方实际占用进程与错误记录关闭外部占用程序/安全软件，或重启 Windows 后重试。"
                }
            }
        }
    };

    let header = if ctx.diag.has_service_activity() || ctx.restore_report.is_some() {
        format!(
            "{}前检测到目标文件或目录正被占用，已中止操作，未修改任何文件、备份或服务持久配置（本轮曾尝试临时停止并恢复目录内运行服务，详见下方解锁与恢复记录）：",
            ctx.op_label
        )
    } else {
        format!(
            "{}前检测到目标文件或目录正被占用，已中止操作，未修改任何文件、备份或系统服务：",
            ctx.op_label
        )
    };

    format!(
        "{header}\n{details}{}{session_section}{proc_hint}\n{action_hint}",
        ctx.snapshot.rm_section
    )
}

fn format_early_precommit_failure(
    err: anyhow::Error,
    diag: &UnlockSessionDiagnostics,
    restore_report: Option<&service_suspend::ServiceRestoreReport>,
) -> anyhow::Error {
    let mut extra_sections = Vec::new();
    if !diag.suspended_services.is_empty() {
        extra_sections.push(format!(
            "本轮已临时停止的版本目录服务：{}",
            diag.suspended_services.join("、")
        ));
    }
    if !diag.uncertain_stop_services.is_empty() {
        extra_sections.push(format!(
            "本轮已向 SCM 发出停止但状态未决的服务（已保留待恢复义务并保护进程）：{}",
            diag.uncertain_stop_services.join("、")
        ));
    }
    for note in &diag.resurgent_service_notes {
        extra_sections.push(format!("SCM 复核停服记录：{note}"));
    }
    if !diag.terminated_processes.is_empty() {
        extra_sections.push(format!(
            "本轮已结束的目标目录进程：{}",
            diag.terminated_processes.join("、")
        ));
    }
    if !diag.remaining_processes.is_empty() {
        extra_sections.push(format!(
            "本轮终止后目录内仍未退出的目标：{}",
            diag.remaining_processes.join("、")
        ));
    }
    for note in &diag.service_skipped_notes {
        extra_sections.push(format!("服务停服跳过说明：{note}"));
    }
    for note in &diag.protected_process_skips {
        extra_sections.push(format!("SCM 服务进程排除跳过：{note}"));
    }
    for stop_err in &diag.service_stop_errors {
        extra_sections.push(format!("服务停服错误：{stop_err}"));
    }
    for kill_err in &diag.process_kill_errors {
        extra_sections.push(format!("结束进程错误：{kill_err}"));
    }
    if let Some(rep) = restore_report {
        extra_sections.extend(rep.format_log_lines());
    }
    if extra_sections.is_empty() {
        return err;
    }
    anyhow::anyhow!(
        "{err:#}\n\n提前中止时的解锁与服务恢复记录（尚未修改任何文件、备份或服务持久配置）：\n{}",
        extra_sections.join("\n")
    )
}

fn ensure_planned_paths_unlocked(
    version_dir: &Path,
    rel_paths: &[String],
    extra_dirs: &[PathBuf],
    files_only: bool,
    op_label: &str,
) -> Result<()> {
    let mut locked = backup::check_paths_unlocked_for_move(version_dir, rel_paths)?;
    for dir in extra_dirs {
        if let Err(err) = backup::check_path_unlocked_for_move(dir) {
            locked.push((dir.display().to_string(), format!("{err:#}")));
        }
    }
    if locked.is_empty() {
        return Ok(());
    }
    let snapshot = capture_lock_snapshot(version_dir, &locked, files_only);
    let diag = UnlockSessionDiagnostics::default();
    let msg = build_lock_failure_message(&LockFailureContext {
        locked: &locked,
        snapshot: &snapshot,
        files_only,
        process_mode: ApplyProcessMode::KeepRunning,
        op_label,
        diag: &diag,
        restore_report: None,
    });
    bail!("{msg}");
}

struct ApplyLockCheckPlan<'a> {
    strict_rel_paths: &'a [String],
    osd_b2_move_rel_paths: &'a [String],
    extra_dirs: &'a [PathBuf],
    files_only: bool,
    process_mode: ApplyProcessMode,
    osd_b2_enabled: bool,
}

fn record_resurgent_recheck(
    recheck: service_suspend::ResurgentRecheckReport,
    diag: &mut UnlockSessionDiagnostics,
    logs: &mut Vec<String>,
) {
    if !recheck.stopped_originally_running.is_empty() {
        let note = format!(
            "原运行服务 {} 在执行期间再次拉起，已通过 SCM 复核停止（保留恢复义务）",
            recheck.stopped_originally_running.join("、")
        );
        logs.push(format!("• [全部解锁] {note}"));
        diag.resurgent_service_notes.push(note);
    }
    if !recheck.stopped_originally_stopped.is_empty() {
        let note = format!(
            "原已停服务 {} 在执行期间被拉起，已通过 SCM 复核停止（因原本已停，完成后不会重新启动）",
            recheck.stopped_originally_stopped.join("、")
        );
        logs.push(format!("• [全部解锁] {note}"));
        diag.resurgent_service_notes.push(note);
    }
    for note in recheck.skipped_notes {
        if !diag.service_skipped_notes.contains(&note) {
            diag.service_skipped_notes.push(note.clone());
        }
        logs.push(format!("⚠ [全部解锁] {note}"));
    }
    for err in recheck.errors {
        if !diag.service_stop_errors.contains(&err) {
            diag.service_stop_errors.push(err.clone());
        }
        logs.push(format!("⚠ [全部解锁] {err}"));
    }
}

fn probe_apply_paths_once(
    version_dir: &Path,
    plan: &ApplyLockCheckPlan<'_>,
    allow_pure_same_volume_osd_delete_probe: bool,
    diag: &UnlockSessionDiagnostics,
) -> Result<Vec<(String, String)>> {
    let mut locked = backup::check_paths_unlocked_for_move(version_dir, plan.strict_rel_paths)?;
    for dir in plan.extra_dirs {
        if let Err(err) = backup::check_path_unlocked_for_move(dir) {
            locked.push((dir.display().to_string(), format!("{err:#}")));
        }
    }
    let vault_files = backup::vault_root_for(version_dir).join("files");
    for rel in plan.osd_b2_move_rel_paths {
        let norm = rel.replace('/', "\\");
        let full = backup::safe_join_under(version_dir, &norm)?;
        if !full.try_exists()? {
            continue;
        }
        if let Err(strict_err) = backup::check_path_unlocked_for_move(&full) {
            if allow_pure_same_volume_osd_delete_probe && is_osd_b2_exe_rel(&norm) {
                let vdst = backup::safe_join_under(&vault_files, &norm)?;
                let running_here = process::list_running_in_dir(version_dir, &[&norm])
                    .map(|v| !v.is_empty())
                    .unwrap_or(false);
                let confirmed_respawn = diag.is_respawned(&norm) || running_here;
                if confirmed_respawn
                    && matches!(vdst.try_exists(), Ok(false))
                    && backup::is_same_volume(&full, &vdst).unwrap_or(false)
                    && backup::check_pure_same_volume_move_unlocked(&full, &vdst).is_ok()
                {
                    continue;
                }
            }
            locked.push((norm, format!("{strict_err:#}")));
        }
    }
    Ok(locked)
}

fn ensure_planned_paths_unlocked_for_apply(
    version_dir: &Path,
    plan: &ApplyLockCheckPlan<'_>,
    mut service_suspension: Option<&mut service_suspend::SubtreeServiceSuspension>,
    diag: &mut UnlockSessionDiagnostics,
    logs: &mut Vec<String>,
) -> std::result::Result<(), Vec<(String, String)>> {
    let allow_pure_osd_delete_probe = !plan.files_only
        && plan.process_mode == ApplyProcessMode::KillAllInVersionDir
        && plan.osd_b2_enabled;
    let osd_defer: &[&str] = if allow_pure_osd_delete_probe {
        &["OSDUtility.exe", "OSDLauncher.exe"]
    } else {
        &[]
    };
    let retry_delays: &[u64] =
        if !plan.files_only && plan.process_mode != ApplyProcessMode::KeepRunning {
            &[30, 50, 80, 120, 180, 250]
        } else {
            &[]
        };

    let mut attempt = 0usize;
    let mut resurgent_rechecks = 0usize;
    loop {
        let locked =
            match probe_apply_paths_once(version_dir, plan, allow_pure_osd_delete_probe, diag) {
                Ok(v) => v,
                Err(err) => {
                    return Err(vec![(
                        version_dir.display().to_string(),
                        format!("{err:#}"),
                    )]);
                }
            };
        if locked.is_empty() {
            return Ok(());
        }
        if attempt >= retry_delays.len() {
            return Err(locked);
        }
        std::thread::sleep(std::time::Duration::from_millis(retry_delays[attempt]));
        attempt += 1;

        // 有限重试期间若目标目录内仍有新拉起的非 OSD 进程，再做一次同句柄校验终止以加速解锁
        // （严格携带全量 SCM 服务排除集，对再次启动的 SCM 服务走有限 SCM 复核停止，绝不作为普通子进程强杀）。
        if !plan.files_only && plan.process_mode == ApplyProcessMode::KillAllInVersionDir {
            let mut exclusions = service_suspension
                .as_deref()
                .map(service_suspend::SubtreeServiceSuspension::process_kill_exclusions)
                .unwrap_or_default();
            if let Ok(sweep) =
                process::terminate_all_in_dir_excluding(version_dir, osd_defer, &exclusions)
            {
                diag.record_terminated_unique(sweep.terminated_unique_names());
                diag.record_respawned_unique(sweep.respawned_exes);
                diag.remaining_processes = sweep.remaining.clone();
                for note in &sweep.skipped_protected {
                    if !diag.protected_process_skips.contains(note) {
                        diag.protected_process_skips.push(note.clone());
                    }
                }
                for err in sweep.errors {
                    if !diag.process_kill_errors.contains(&err) {
                        diag.process_kill_errors.push(err);
                    }
                }
                if resurgent_rechecks < 2
                    && (!sweep.skipped_protected.is_empty() || !sweep.remaining.is_empty())
                    && let Some(susp) = service_suspension.as_deref_mut()
                    && susp.has_known_services()
                {
                    resurgent_rechecks += 1;
                    match susp.recheck_and_stop_resurgent() {
                        Ok(recheck) if !recheck.is_empty() => {
                            diag.uncertain_stop_services = susp.uncertain_stop_names();
                            record_resurgent_recheck(recheck, diag, logs);
                            exclusions = susp.process_kill_exclusions();
                            if let Ok(after) = process::terminate_all_in_dir_excluding(
                                version_dir,
                                osd_defer,
                                &exclusions,
                            ) {
                                diag.record_terminated_unique(after.terminated_unique_names());
                                diag.remaining_processes = after.remaining;
                            }
                        }
                        Ok(_) => {}
                        Err(err) => {
                            let msg = format!("有限重试期间复核目录内 SCM 服务失败: {err:#}");
                            if !diag.service_stop_errors.contains(&msg) {
                                diag.service_stop_errors.push(msg.clone());
                                logs.push(format!("⚠ [全部解锁] {msg}"));
                            }
                        }
                    }
                }
            }
        }
    }
}

pub fn apply_all(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
    no_kill: bool,
) -> Result<Vec<String>> {
    apply_all_with_options(override_dir, cfg, no_kill, false, false)
}

pub fn apply_all_with_cleanup(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
    no_kill: bool,
    cleanup_old_versions: bool,
) -> Result<Vec<String>> {
    apply_all_with_options(override_dir, cfg, no_kill, false, cleanup_old_versions)
}

pub fn apply_all_with_options(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
    no_kill: bool,
    kill_resident: bool,
    cleanup_old_versions: bool,
) -> Result<Vec<String>> {
    apply_all_with_confirmed_resident(
        override_dir,
        cfg,
        no_kill,
        kill_resident,
        None,
        cleanup_old_versions,
    )
}

/// 供 GUI 在用户确认驻留进程弹窗后调用：若 `confirmed_resident` 为 `Some(list)`，
/// 仅允许结束该确认清单内列出的进程；若确认后目标目录又出现了不在清单中的新进程名，
/// 则安全中止且绝不结束未列出的进程。
pub fn apply_all_with_confirmed_resident(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
    no_kill: bool,
    kill_resident: bool,
    confirmed_resident: Option<&[String]>,
    cleanup_old_versions: bool,
) -> Result<Vec<String>> {
    let process_mode = if kill_resident {
        ApplyProcessMode::KillResidentProtected
    } else {
        ApplyProcessMode::KeepRunning
    };
    apply_all_with_process_mode(
        override_dir,
        cfg,
        no_kill,
        process_mode,
        confirmed_resident,
        cleanup_old_versions,
    )
}

/// 显式进程解锁模式入口（支持 `KeepRunning`、`KillResidentProtected` 与 `KillAllInVersionDir`）。
pub fn apply_all_with_process_mode(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
    no_kill: bool,
    process_mode: ApplyProcessMode,
    confirmed_resident: Option<&[String]>,
    cleanup_old_versions: bool,
) -> Result<Vec<String>> {
    apply_all_with_confirmed_target(
        override_dir,
        cfg,
        no_kill,
        process_mode,
        confirmed_resident,
        None,
        cleanup_old_versions,
    )
}

struct ApplyExecutionOptions<'a> {
    override_dir: Option<&'a Path>,
    no_kill: bool,
    process_mode: ApplyProcessMode,
    confirmed_resident: Option<&'a [String]>,
    confirmed_version_dir: Option<&'a Path>,
    cleanup_old_versions: bool,
}

/// 供 GUI 确认弹窗调用：在支持显式进程解锁模式的同时，锁定预览时确认的目标版本目录 `confirmed_version_dir`，
/// 防止默认目录切换或目录漂移导致对非预览目录执行全部终止。
pub fn apply_all_with_confirmed_target(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
    no_kill: bool,
    process_mode: ApplyProcessMode,
    confirmed_resident: Option<&[String]>,
    confirmed_version_dir: Option<&Path>,
    cleanup_old_versions: bool,
) -> Result<Vec<String>> {
    let opts = ApplyExecutionOptions {
        override_dir,
        no_kill,
        process_mode,
        confirmed_resident,
        confirmed_version_dir,
        cleanup_old_versions,
    };
    apply_all_with_system_preflight(&opts, cfg, services::preflight_apply_system)
}

fn verify_confirmed_version_dir(resolved: &Path, confirmed: &Path) -> Result<()> {
    let canon_resolved = std::fs::canonicalize(resolved)
        .with_context(|| format!("规范化当前目标目录失败: {}", resolved.display()))?;
    let canon_confirmed = std::fs::canonicalize(confirmed)
        .with_context(|| format!("规范化预览确认目录失败: {}", confirmed.display()))?;
    if !canon_resolved
        .to_string_lossy()
        .eq_ignore_ascii_case(&canon_confirmed.to_string_lossy())
    {
        bail!(
            "目标版本目录已发生变化（预览确认目录: {}，当前解析目录: {}），已安全中止且未结束任何进程或修改文件，请重新点击「应用到本机」核对。",
            confirmed.display(),
            resolved.display()
        );
    }
    Ok(())
}

fn filter_confirmed_resident_targets<'a>(
    running: &[String],
    resident_names: &[&'a str],
    confirmed: &[String],
) -> Result<Vec<&'a str>> {
    let unexpected: Vec<String> = running
        .iter()
        .filter(|cur| !confirmed.iter().any(|ok| ok.eq_ignore_ascii_case(cur)))
        .cloned()
        .collect();
    if !unexpected.is_empty() {
        bail!(
            "确认后检测到目标目录出现新的驻留进程（{}），不在原确认清单（{}）内。已安全中止，未结束未列出的进程，也未修改任何文件或系统服务；请重新点击「应用到本机」核对最新进程清单。",
            unexpected.join("、"),
            confirmed.join("、")
        );
    }
    Ok(confirmed
        .iter()
        .filter_map(|name| {
            resident_names
                .iter()
                .copied()
                .find(|allowed| allowed.eq_ignore_ascii_case(name))
        })
        .collect())
}

fn apply_all_with_system_preflight<F>(
    opts: &ApplyExecutionOptions<'_>,
    cfg: &SlimmerConfig,
    system_preflight: F,
) -> Result<Vec<String>>
where
    F: FnOnce(&Path, &ServiceConfig, bool) -> Result<()>,
{
    let override_dir = opts.override_dir;
    let no_kill = opts.no_kill;
    let process_mode = opts.process_mode;
    let confirmed_resident = opts.confirmed_resident;
    let confirmed_version_dir = opts.confirmed_version_dir;
    let cleanup_old_versions = opts.cleanup_old_versions;

    if cfg.files_only && process_mode != ApplyProcessMode::KeepRunning {
        bail!("离线副本模式（--files-only）禁止结束任何系统进程或停止系统服务");
    }
    if no_kill && process_mode != ApplyProcessMode::KeepRunning {
        bail!("--no-kill 与自动结束进程模式互斥，已拒绝执行");
    }
    let (version_dir, mut older_dirs) = resolve_operation_dir(override_dir, cfg.files_only)?;
    if let Some(expected_dir) = confirmed_version_dir {
        verify_confirmed_version_dir(&version_dir, expected_dir)?;
    }
    let ver_name = version_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if !process::is_supported_version(ver_name) {
        bail!(
            "不支持的小米电脑管家版本目录 {ver_name}（仅支持 {}），已停止操作，未修改任何文件或系统配置。",
            process::SUPPORTED_VERSIONS.join(" / ")
        );
    }
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    let _system = lock_target(&version_dir, cfg.files_only, cfg.lan_continuity_fix)?;
    if cleanup_old_versions {
        let root = override_dir.context("清理旧版本必须显式指定产品根目录")?;
        if cfg.files_only
            || cfg.services.disk_cleanup != ServiceMode::RemoveB2
            || version_dir.parent() != Some(std::path::absolute(root)?.as_path())
        {
            bail!("清理旧版本需要指定已登记的产品根目录且启用磁盘清理 B2，离线模式不可用")
        }
        for old in &older_dirs {
            process::verify_older_version(&version_dir, old)?;
        }
    } else {
        older_dirs.clear();
    }
    services::preflight_vault_and_state(&version_dir)?;
    system_preflight(&version_dir, &cfg.services, cfg.files_only)?;
    background_opt::preflight_osd_quiet_apply(
        &version_dir,
        &cfg.background_opt,
        cfg.services.osd,
        cfg.files_only,
    )?;
    background_opt::preflight_apply(&version_dir, &cfg.background_opt, cfg.files_only)?;
    let saved_cfg = read_saved_config(&version_dir)?;
    // 本轮不会操作守护任务时，只检查已有状态。否则在关闭窗口和提交文件前确认归属。
    let blocked = if !cfg.files_only && cfg.lan_continuity_fix {
        continuity_blocker(services::detect_micont_health())
    } else {
        None
    };
    if cfg.files_only || blocked.is_some() {
        continuity::load_state_checked(&version_dir)?;
    } else {
        continuity::preflight_guard(&version_dir, cfg.lan_continuity_fix)
            .context("登录守护任务预检失败，本次尚未关闭程序或修改文件、后台服务")?;
    }
    let file_plan = crate::infra::file_plan::prepare(&version_dir, Some(cfg))?;
    let mut logs = vec![format!("▶ 目标版本目录: {}", version_dir.display())];
    if !cfg.files_only
        && runtime::auto_trim::stop_watcher_for_exclusive_op().context(
            "应用前停止当前会话 WebView2 自动回收监听失败，已中止本次应用，未修改任何文件或服务",
        )?
    {
        logs.push("• 已先停止当前会话中的 WebView2 自动回收监听，避免与应用操作冲突".into());
    }

    let mut unlock_diag = UnlockSessionDiagnostics::default();
    let mut service_suspension: Option<service_suspend::SubtreeServiceSuspension> = None;

    if !no_kill && !cfg.files_only && process_mode == ApplyProcessMode::KillAllInVersionDir {
        // 1. 优先经 SCM 按依赖顺序同句柄复核并临时停止当前版本目录内匹配服务（SCM 枚举失败直接中止，绝不空结果放行全杀）
        let susp = service_suspend::suspend_subtree_services(&version_dir)?;
        let confirmed_stopped = susp.confirmed_stopped_names();
        let uncertain_stopped = susp.uncertain_stop_names();
        if !confirmed_stopped.is_empty() {
            logs.push(format!(
                "• [全部解锁] 已通过 SCM 按依赖顺序临时停止当前版本目录内服务（完成后将按配置尝试恢复）：{}",
                confirmed_stopped.join(" → ")
            ));
        }
        if !uncertain_stopped.is_empty() {
            logs.push(format!(
                "⚠ [全部解锁] 以下服务已向 SCM 发出停止但未确认进入 STOPPED（已保留待恢复义务并保护其进程不被强杀）：{}",
                uncertain_stopped.join("、")
            ));
        }
        for note in susp.skipped_external_dependents() {
            logs.push(format!("⚠ [全部解锁] {note}"));
        }
        for err in susp.stop_errors() {
            logs.push(format!("⚠ [全部解锁] {err}"));
        }
        unlock_diag.suspended_services = confirmed_stopped;
        unlock_diag.uncertain_stop_services = uncertain_stopped;
        unlock_diag.service_stop_errors = susp.stop_errors().to_vec();
        unlock_diag.service_skipped_notes = susp.skipped_external_dependents().to_vec();
        service_suspension = Some(susp);
    }

    enum PrecommitError {
        Locked(Vec<(String, String)>),
        Other(anyhow::Error),
    }

    // 所有在临时停服之后的预提交步骤均纳入同一错误兜底块：
    // 若遇占用失败，先在服务仍处挂起态时采集 Restart Manager 锁持有者与运行观察，再显式恢复应恢复服务并如实报告。
    let precommit_res: std::result::Result<(), PrecommitError> = (|| {
        if !no_kill && !cfg.files_only {
            match process_mode {
                ApplyProcessMode::KillAllInVersionDir => {
                    // 2. 极短窗口关闭可见主窗口（无可见窗口时不等待），随即结束版本目录子树内全部非 SCM 排除进程
                    let closed = process::close_windows_with_wait(
                        &version_dir,
                        &["XiaomiPCManager", "XaAppStore", "OSDLauncher", "OSDUtility"],
                        150,
                    )
                    .map_err(PrecommitError::Other)?;
                    if closed > 0 {
                        logs.push(format!(
                            "• [全部解锁] 已向当前版本目录内 {closed} 个可见窗口发送关闭请求"
                        ));
                    }
                    let osd_defer: &[&str] = if cfg.services.osd == ServiceMode::RemoveB2 {
                        &["OSDUtility.exe", "OSDLauncher.exe"]
                    } else {
                        &[]
                    };
                    let mut kill_exclusions = service_suspension
                        .as_ref()
                        .map(service_suspend::SubtreeServiceSuspension::process_kill_exclusions)
                        .unwrap_or_default();
                    let report = process::terminate_all_in_dir_excluding(
                        &version_dir,
                        osd_defer,
                        &kill_exclusions,
                    )
                    .context("结束当前版本目录内全部进程阶段失败")
                    .map_err(PrecommitError::Other)?;
                    let killed_names = report.terminated_unique_names();
                    if !killed_names.is_empty() {
                        logs.push(format!(
                            "• [全部解锁] 已核验真实路径并结束当前版本目录内进程: {}",
                            killed_names.join(", ")
                        ));
                    }
                    let mut deferred_osd_respawns = Vec::new();
                    let mut other_respawns = Vec::new();
                    for name in &report.respawned_exes {
                        if osd_defer.iter().any(|d| d.eq_ignore_ascii_case(name)) {
                            deferred_osd_respawns.push(name.clone());
                        } else {
                            other_respawns.push(name.clone());
                        }
                    }
                    if !deferred_osd_respawns.is_empty() {
                        logs.push(format!(
                            "• [全部解锁] 检测到 OSD 组件 {} 被外部机制快速重拉，将在按写前日志移出 OSDLauncher.exe 后再核验终止",
                            deferred_osd_respawns.join(", ")
                        ));
                    }
                    if !other_respawns.is_empty() {
                        logs.push(format!(
                            "⚠ [全部解锁] 检测到以下进程在终止后再次启动（非 OSD 延后项），将在有限重试与预提交阶段核验占用: {}",
                            other_respawns.join(", ")
                        ));
                    }
                    for note in &report.skipped_protected {
                        logs.push(format!("⚠ [全部解锁] 已按 SCM 排除集跳过服务进程: {note}"));
                    }
                    for err in &report.errors {
                        logs.push(format!("⚠ [全部解锁] 结束进程异常: {err}"));
                    }
                    unlock_diag.record_terminated_unique(killed_names);
                    unlock_diag.record_respawned_unique(report.respawned_exes);
                    unlock_diag.remaining_processes = report.remaining.clone();
                    unlock_diag
                        .protected_process_skips
                        .extend(report.skipped_protected.iter().cloned());
                    unlock_diag.process_kill_errors.extend(report.errors);

                    // 3. 若停服快照后检测到已识别 SCM 服务（如原已停或本次已停的 handoff_service）再次拉起，
                    // 不作为普通子进程强杀，而是走 SCM 有限复核停止并刷新排除集。
                    if (!report.skipped_protected.is_empty() || !report.remaining.is_empty())
                        && let Some(susp) = service_suspension.as_mut()
                        && susp.has_known_services()
                    {
                        match susp.recheck_and_stop_resurgent() {
                            Ok(recheck) if !recheck.is_empty() => {
                                unlock_diag.uncertain_stop_services = susp.uncertain_stop_names();
                                record_resurgent_recheck(recheck, &mut unlock_diag, &mut logs);
                                kill_exclusions = susp.process_kill_exclusions();
                                if let Ok(after) = process::terminate_all_in_dir_excluding(
                                    &version_dir,
                                    osd_defer,
                                    &kill_exclusions,
                                ) {
                                    unlock_diag
                                        .record_terminated_unique(after.terminated_unique_names());
                                    unlock_diag.record_respawned_unique(after.respawned_exes);
                                    unlock_diag.remaining_processes = after.remaining;
                                    for err in after.errors {
                                        if !unlock_diag.process_kill_errors.contains(&err) {
                                            unlock_diag.process_kill_errors.push(err);
                                        }
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                let msg = format!("复核目录内再次运行的 SCM 服务失败: {err:#}");
                                unlock_diag.service_stop_errors.push(msg.clone());
                                logs.push(format!("⚠ [全部解锁] {msg}"));
                            }
                        }
                    }

                    if !unlock_diag.remaining_processes.is_empty() {
                        logs.push(format!(
                            "⚠ [全部解锁] 结束目录内进程后仍检测到未退出目标: {}",
                            unlock_diag.remaining_processes.join(", ")
                        ));
                    }
                }
                ApplyProcessMode::KillResidentProtected => {
                    close_affected(&version_dir, Some(cfg), &mut logs)
                        .map_err(PrecommitError::Other)?;
                    let resident_names = resident_process_names_for(cfg, saved_cfg.as_ref());
                    if !resident_names.is_empty() {
                        let resident = process::list_running_in_dir(&version_dir, &resident_names)
                            .map_err(PrecommitError::Other)?;
                        if !resident.is_empty() {
                            let target_names: Vec<&str> =
                                if let Some(confirmed) = confirmed_resident {
                                    filter_confirmed_resident_targets(
                                        &resident,
                                        &resident_names,
                                        confirmed,
                                    )
                                    .map_err(PrecommitError::Other)?
                                } else {
                                    resident_names.clone()
                                };
                            let killed = process::terminate_in_dir(&version_dir, &target_names)
                                .map_err(PrecommitError::Other)?;
                            if !killed.is_empty() {
                                unlock_diag.record_terminated_unique(killed.clone());
                                logs.push(format!(
                                    "• 已按确认结束目标目录非核心驻留进程并复检退出: {}",
                                    killed.join(", ")
                                ));
                            }
                        }
                    }
                }
                ApplyProcessMode::KeepRunning => {
                    close_affected(&version_dir, Some(cfg), &mut logs)
                        .map_err(PrecommitError::Other)?;
                    let all_running =
                        process::list_all_running_in_dir(&version_dir).unwrap_or_default();
                    if !all_running.is_empty() {
                        logs.push(format!(
                            "⚠ 检测到当前版本目录仍有进程在运行（{}），直接执行可能触发文件占用或 B2 服务待删锁定（DeleteFlag=1）。若遇占用请先退出管家，或在确认可能短暂中断互联后使用 --kill-all / GUI「结束全部管家进程并继续」。",
                            all_running.join(", ")
                        ));
                    }
                }
            }
        }

        let mut strict_lock_targets = file_plan.existing_target_rel_paths();
        let svc_planned =
            services::planned_file_targets_for_apply(&version_dir, &cfg.services, cfg.files_only)
                .map_err(PrecommitError::Other)?;
        let mut osd_b2_move_targets = Vec::new();
        let split_osd_b2 = !cfg.files_only
            && process_mode == ApplyProcessMode::KillAllInVersionDir
            && cfg.services.osd == ServiceMode::RemoveB2;
        for rel in svc_planned {
            if split_osd_b2 && is_osd_b2_exe_rel(&rel) {
                osd_b2_move_targets.push(rel);
            } else {
                strict_lock_targets.push(rel);
            }
        }
        let (opt_rel_targets, opt_extra_paths) =
            background_opt::planned_file_targets_for_apply(&version_dir, &cfg.background_opt)
                .map_err(PrecommitError::Other)?;
        strict_lock_targets.extend(opt_rel_targets);
        let mut extra_lock_paths = older_dirs.clone();
        extra_lock_paths.extend(opt_extra_paths);

        let lock_plan = ApplyLockCheckPlan {
            strict_rel_paths: &strict_lock_targets,
            osd_b2_move_rel_paths: &osd_b2_move_targets,
            extra_dirs: &extra_lock_paths,
            files_only: cfg.files_only,
            process_mode,
            osd_b2_enabled: cfg.services.osd == ServiceMode::RemoveB2,
        };
        ensure_planned_paths_unlocked_for_apply(
            &version_dir,
            &lock_plan,
            service_suspension.as_mut(),
            &mut unlock_diag,
            &mut logs,
        )
        .map_err(PrecommitError::Locked)?;
        Ok(())
    })();

    if let Err(pre_err) = precommit_res {
        match pre_err {
            PrecommitError::Locked(locked) => {
                // 关键顺序：先在服务仍处挂起状态时采集 Restart Manager 真实锁持有者与目录运行快照，
                // 再恢复临时停止的服务，避免重启后的服务/宿主被误归因为锁持有者。
                let lock_snapshot = capture_lock_snapshot(&version_dir, &locked, cfg.files_only);
                let restore_report = service_suspension
                    .take()
                    .map(|susp| susp.restore_real(&version_dir));
                let msg = build_lock_failure_message(&LockFailureContext {
                    locked: &locked,
                    snapshot: &lock_snapshot,
                    files_only: cfg.files_only,
                    process_mode,
                    op_label: "提交文件补丁与后台组件变更",
                    diag: &unlock_diag,
                    restore_report: restore_report.as_ref(),
                });
                bail!("{msg}");
            }
            PrecommitError::Other(err) => {
                let restore_report = service_suspension
                    .take()
                    .map(|susp| susp.restore_real(&version_dir));
                return Err(format_early_precommit_failure(
                    err,
                    &unlock_diag,
                    restore_report.as_ref(),
                ));
            }
        }
    }

    let originally_running_services: BTreeSet<String> = service_suspension
        .as_ref()
        .map(service_suspend::SubtreeServiceSuspension::originally_running_names)
        .unwrap_or_default();
    let final_kill_exclusions = service_suspension
        .as_ref()
        .map(service_suspend::SubtreeServiceSuspension::process_kill_exclusions)
        .unwrap_or_default();

    let commit_and_apply = (|| -> Result<()> {
        logs.extend(file_plan.commit()?);
        upgrade::record_current(&version_dir, cfg.files_only)?;
        let runtime_ctx = services::ApplyRuntimeContext {
            originally_running_services,
            kill_all_in_version_dir: process_mode == ApplyProcessMode::KillAllInVersionDir,
            process_kill_exclusions: final_kill_exclusions,
        };
        apply_services(
            &version_dir,
            &older_dirs,
            cfg,
            no_kill,
            blocked,
            &runtime_ctx,
            &mut logs,
        )
    })();

    // 无论应用成功还是在提交/服务阶段失败，均立即按逆依赖顺序恢复应恢复的临时停止服务
    // （不启动原来已停的服务，不复活按配置禁用/移除项）。
    let restore_report = service_suspension
        .take()
        .map(|susp| susp.restore_real(&version_dir));
    if let Some(ref rep) = restore_report {
        logs.extend(rep.format_log_lines());
    }

    if let Err(err) = commit_and_apply {
        bail!(
            "文件补丁阶段已执行或后续操作未完成。请保留备份和保险箱，核对状态后重试或还原。\n{err:#}\n\n执行记录\n{}",
            logs.join("\n")
        );
    }

    if !cfg.files_only {
        let micont = services::detect_micont_health();
        if micont.is_broken() {
            logs.push(format!(
                "⚠ [核心互联体检] 检测到 micont_service 异常：{} —— 建议在「2. 后台服务与互联」页点击「一键修复互联服务」或运行 BetterMiPC_CLI repair-micont。",
                micont.summary_text()
            ));
        }
    }

    let has_restore_err = restore_report
        .as_ref()
        .is_some_and(|r| !r.errors.is_empty());
    logs.push(
        if cfg.files_only {
            "★ 离线副本处理完成，未操作系统服务。"
        } else if has_restore_err {
            "★ 应用已完成，但有临时停止的服务未能自动恢复启动，请查看上方「服务恢复失败」提示。"
        } else {
            "★ 本次处理结束，请查看上方跳过、冲突和待重启提示。"
        }
        .into(),
    );
    Ok(logs)
}

fn apply_services(
    version_dir: &Path,
    older_dirs: &[PathBuf],
    cfg: &SlimmerConfig,
    no_kill: bool,
    blocked: Option<MicontHealth>,
    runtime_ctx: &services::ApplyRuntimeContext,
    logs: &mut Vec<String>,
) -> Result<()> {
    let mut persisted_cfg = cfg.clone();
    if cfg.files_only {
        persisted_cfg.lan_continuity_fix = false;
        persisted_cfg.background_opt.disable_remote_desk = false;
        persisted_cfg.background_opt.disable_ai_service = false;
        persisted_cfg.background_opt.osd_quiet = false;
    } else if cfg.lan_continuity_fix {
        logs.extend(continuity::revert_services_before_reapply(version_dir)?);
    } else {
        logs.extend(continuity::apply(version_dir, false, false, false)?);
    }
    if cfg.background_opt.osd_quiet {
        // 严格写前落盘顺序：先备份原 HKCU 值并原子落盘，再写入 0，最后才由 services::apply 恢复 OSDUtility/OSDLauncher。
        logs.extend(background_opt::apply_osd_quiet_before_services(
            version_dir,
            cfg.files_only,
        )?);
    }
    logs.extend(services::apply_with_runtime_ctx(
        version_dir,
        older_dirs,
        &cfg.services,
        cfg.files_only,
        runtime_ctx,
    )?);
    if !cfg.background_opt.osd_quiet {
        // 若此前启用过 OSD 静默等待，先由 services::apply 保持 OSD 保留或切回 B2/B1，再还原 HKCU 原值并清状态。
        logs.extend(background_opt::revert_osd_quiet_after_services(
            version_dir,
            cfg.files_only,
        )?);
    }
    logs.extend(background_opt::apply_with_originally_running(
        version_dir,
        &cfg.background_opt,
        cfg.files_only,
        &runtime_ctx.originally_running_services,
    )?);
    if persisted_cfg.lan_continuity_fix {
        // 预检时已跳过的任务不能中途启用。通过预检后仍需在 B1/B2 完成时复核服务。
        if let Some(micont) =
            blocked.or_else(|| continuity_blocker(services::detect_micont_health()))
        {
            persisted_cfg.lan_continuity_fix = false;
            logs.push(format!(
                "⚠ 已跳过互联自愈，检查时的服务状态为 {}，请先检查互联服务",
                micont.summary_text()
            ));
        } else {
            logs.extend(continuity::apply(version_dir, true, false, !no_kill)
                .context("后台精简阶段已执行，互联自愈未完成。排除原因后可在「2. 后台服务与互联」点击「启用双层自愈」，或运行 BetterMiPC_CLI continuity apply，无需重新精简")?);
        }
    }
    if let Some(st) = services::load_state_checked(version_dir)?
        && !st.awaiting_reboot.is_empty()
    {
        logs.push(format!(
            "⚠ 下列服务正在等待重启复核：{}",
            st.awaiting_reboot.join(", ")
        ));
    }

    // 持久化当前生效配置，下次启动 GUI 自动回显
    backup::ensure_trusted_vault_dir(&backup::vault_root_for(version_dir))?;
    persisted_cfg.save_to_file(&applied_config_path(version_dir))?;
    upgrade::mark_applied_once(version_dir)?;
    Ok(())
}

pub fn revert_all(
    override_dir: Option<&Path>,
    files_only: bool,
    no_kill: bool,
) -> Result<Vec<String>> {
    let (version_dir, _) = resolve_operation_dir(override_dir, files_only)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    let _system = lock_target(&version_dir, files_only, false)?;
    services::preflight_revert(&version_dir)?;
    services::preflight_revert_system(&version_dir, files_only)?;
    background_opt::preflight_revert(&version_dir, files_only)?;
    background_opt::preflight_osd_quiet_revert(&version_dir, files_only)?;
    if files_only {
        continuity::load_state_checked(&version_dir)?;
    } else {
        continuity::preflight_guard(&version_dir, false)
            .context("登录守护任务还原预检失败，尚未关闭程序或还原文件、后台服务")?;
    }
    let file_plan = crate::infra::file_plan::prepare(&version_dir, None)?;
    let mut logs = vec![format!("▶ 开始还原: {}", version_dir.display())];
    if !files_only
        && runtime::auto_trim::stop_watcher_for_exclusive_op().context(
            "还原前停止当前会话 WebView2 自动回收监听失败，已中止本次还原，未修改任何文件或服务",
        )?
    {
        logs.push("• 已先停止当前会话中的 WebView2 自动回收监听，避免与还原操作冲突".into());
    }
    // 旧工具仅在部分后台状态中写入版本。还原会清除该状态，先为现有非空保险箱保留归属。
    if backup::vault_root_for(&version_dir).is_dir()
        && (services::load_state_checked(&version_dir)?.is_some()
            || background_opt::load_state_checked(&version_dir)?.is_some()
            || !continuity::load_state_checked(&version_dir)?.is_empty()
            || read_saved_config(&version_dir)?.is_some())
    {
        upgrade::record_current(&version_dir, files_only)?;
    }
    if !no_kill && !files_only {
        close_affected(&version_dir, None, &mut logs)?;
    }
    let mut revert_lock_targets = file_plan.existing_target_rel_paths();
    revert_lock_targets.extend(services::planned_file_targets_for_revert(&version_dir)?);
    let (opt_revert_rel, opt_revert_extra) =
        background_opt::planned_file_targets_for_revert(&version_dir)?;
    revert_lock_targets.extend(opt_revert_rel);
    ensure_planned_paths_unlocked(
        &version_dir,
        &revert_lock_targets,
        &opt_revert_extra,
        files_only,
        "还原文件与插件",
    )?;
    logs.extend(file_plan.commit()?);
    let svc_out = services::revert_detailed(&version_dir, files_only)
        .context("文件还原阶段已执行，后台组件尚未完成，已保留记录供核对")?;
    if !svc_out.remaining.awaiting_reboot.is_empty() {
        logs.push(format!(
            "⚠ 下列服务已导入，需重启后再次还原并核对运行状态：{}",
            svc_out.remaining.awaiting_reboot.join(", ")
        ));
    }
    logs.extend(svc_out.logs);

    let mut failures = svc_out.failures;
    let opt_remaining = match background_opt::revert_detailed(&version_dir, files_only) {
        Ok(opt_out) => {
            logs.extend(opt_out.logs);
            failures.extend(opt_out.failures);
            opt_out.remaining
        }
        Err(e) => {
            failures.push(format!("后台优化还原失败: {e:#}"));
            background_opt::load_state_checked(&version_dir)
                .ok()
                .flatten()
                .unwrap_or_default()
        }
    };
    let cont_revert_failed = match continuity::revert(&version_dir, files_only, !no_kill) {
        Ok(c_logs) => {
            logs.extend(c_logs);
            false
        }
        Err(e) => {
            failures.push(format!("局域网互联修复还原失败: {e:#}"));
            true
        }
    };

    let cont_remaining = match continuity::load_state_checked(&version_dir) {
        Ok(st) => st,
        Err(e) => {
            if files_only || !cont_revert_failed {
                failures.push(format!("读取局域网互联修复状态文件失败: {e:#}"));
            }
            continuity::ContinuityFixState::default()
        }
    };
    if !failures.is_empty() {
        anyhow::bail!(
            "部分服务/计划任务/文件还原失败（已保留 {} 项服务、{} 项后台优化与 {} 项互联修复状态供重试）：\n{}\n\n失败明细：\n{}",
            svc_out.remaining.total_items(),
            opt_remaining.total_items(),
            usize::from(!cont_remaining.is_empty()),
            logs.join("\n"),
            failures.join("\n")
        );
    }

    if svc_out.remaining.is_empty() && opt_remaining.is_empty() && cont_remaining.is_empty() {
        let cfg_path = applied_config_path(&version_dir);
        if cfg_path.is_file() {
            backup::ensure_no_reparse_point(&cfg_path)?;
            std::fs::remove_file(cfg_path)?;
        }
        let has_purged = svc_out.remaining.has_purged_history();
        let has_cont_conflicts = !cont_remaining.conflicts.is_empty();
        if !has_purged && !has_cont_conflicts {
            logs.push("★ 已完成本次有记录的还原操作。".into());
        } else {
            if has_purged {
                let purged_cnt = svc_out.remaining.purged_version_paths.len()
                    + svc_out.remaining.purged_old_versions.len();
                logs.push(format!(
                    "• 共 {purged_cnt} 项历史文件/旧版本目录因曾执行「清空保险箱」已被永久删除，无法从本地恢复。"
                ));
            }
            if has_cont_conflicts {
                logs.push(format!(
                    "• 仍有 {} 项局域网互联服务存在外部修改冲突记录（已保留冲突记录，未覆盖外部配置）。",
                    cont_remaining.conflicts.len()
                ));
            }
        }
    } else {
        logs.push(format!(
            "• 已完成部分还原，尚有 {} 项后台或文件记录、{} 项后台优化记录与 {} 份互联状态。请核对日志，待重启项需重启后重试。",
            svc_out.remaining.total_items(),
            opt_remaining.total_items(),
            usize::from(!cont_remaining.is_empty())
        ));
    }

    Ok(logs)
}

pub fn apply_continuity_only(override_dir: Option<&Path>, no_restart: bool) -> Result<Vec<String>> {
    let (version_dir, _) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    let _system = lock_target(&version_dir, false, true)?;
    if let Some(micont) = continuity_blocker(services::detect_micont_health()) {
        bail!(
            "无法直接启用局域网互联自愈：检测到 micont_service 状态异常（{}）。请先点击 GUI「一键修复互联服务」或运行 BetterMiPC_CLI repair-micont。",
            micont.summary_text()
        );
    }

    continuity::preflight_guard(&version_dir, true)
        .context("登录守护任务预检失败，本次尚未修改互联服务")?;
    upgrade::record_current(&version_dir, false)?;
    let mut logs = vec![format!("▶ 目标版本目录: {}", version_dir.display())];
    logs.extend(continuity::apply(&version_dir, true, false, !no_restart)?);
    sync_applied_continuity_flag(&version_dir, true)?;
    logs.push("• 本次仅处理互联自愈，未重新执行界面或后台精简。".into());
    Ok(logs)
}

pub fn revert_continuity_only(
    override_dir: Option<&Path>,
    no_restart: bool,
) -> Result<Vec<String>> {
    let (version_dir, _) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    let _system = lock_target(&version_dir, false, false)?;
    continuity::load_state_checked(&version_dir)?;
    let mut logs = vec![format!("▶ 目标版本目录: {}", version_dir.display())];
    logs.extend(continuity::revert(&version_dir, false, !no_restart)?);
    sync_applied_continuity_flag(&version_dir, false)?;
    Ok(logs)
}

fn sync_applied_continuity_flag(version_dir: &Path, enabled: bool) -> Result<()> {
    let path = applied_config_path(version_dir);
    if path.is_file() {
        backup::ensure_no_reparse_point(&path)?;
        if let Ok(mut cfg) = SlimmerConfig::load_from_file(&path) {
            cfg.lan_continuity_fix = enabled;
            cfg.save_to_file(&path)?;
        }
    }
    Ok(())
}

pub fn preview_purge(override_dir: Option<&Path>) -> Result<services::PurgePlan> {
    let (dir, _) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&dir)?;
    upgrade::check_current(&dir, None)?;
    services::preview_purge(&dir)
}

pub fn confirm_purge(plan: &services::PurgePlan) -> Result<Vec<String>> {
    let (dir, _) = process::resolve_version_dir(Some(&plan.version_dir))?;
    if dir != plan.version_dir {
        bail!("目标版本目录已发生变化")
    }
    let _op_lock = backup::OperationLock::acquire(&dir)?;
    upgrade::check_current(&dir, None)?;
    let offline = read_saved_config(&dir)?.is_some_and(|c| c.files_only)
        || process::require_install(&dir, false).is_err();
    upgrade::record_current(&dir, offline)?;
    services::execute_purge(plan)
}

/// 一键修复/优化核心互联服务 `micont_service`（XiaoMi Continuity Service）。
pub fn repair_micont_service(override_dir: Option<&Path>, no_kill: bool) -> Result<Vec<String>> {
    let (version_dir, _) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    let _system = lock_target(&version_dir, false, true)?;
    continuity::load_state_checked(&version_dir)?;

    let mut logs = vec![format!(
        "▶ 开始检测并修复核心互联服务 micont_service（版本目录: {}）",
        version_dir.display()
    )];

    if !no_kill
        && matches!(
            services::detect_micont_health(),
            MicontHealth::MarkedForDelete { .. }
        )
    {
        let killed =
            process::close_windows(&version_dir, &["XiaomiPCManager", "MiSmartShareHost"])?;
        if killed > 0 {
            logs.push(format!(
                "• 已请求关闭 {killed} 个可见主窗口，隐藏托盘窗口未受影响"
            ));
        }
    }

    logs.extend(services::repair_micont_service(&version_dir)?);
    let cont_st = continuity::detect_status(&version_dir);
    if !cont_st.logon_task_installed {
        logs.push(
            "• 提示：若电脑重启后或锁屏停留后仍无法发现手机，可在「2. 后台服务与互联」点击「启用双层自愈」或运行 BetterMiPC_CLI continuity apply 启用协同服务依赖与登录守护任务。".into(),
        );
    }
    Ok(logs)
}

pub fn recover_poisoned_service_backups(
    override_dir: Option<&Path>,
    mode: services::PoisonedBackupRecoveryMode,
) -> Result<Vec<String>> {
    let (version_dir, _) = resolve_operation_dir(override_dir, false)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    let _system = lock_target(&version_dir, false, false)?;
    let mut logs = vec![format!("▶ 异常服务备份脱困: {}", version_dir.display())];
    logs.extend(services::recover_poisoned_service_backups(
        &version_dir,
        mode,
    )?);
    Ok(logs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continuity_only_preserves_missing_and_custom_settings() {
        let root = std::env::temp_dir().join(format!("bettermipc_resume_{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let dir = root.join("6.0.0.39");
        let path = applied_config_path(&dir);
        sync_applied_continuity_flag(&dir, true).unwrap();
        assert!(!path.exists());

        let mut cfg = SlimmerConfig::all_keep();
        cfg.services.audio_cast = ServiceMode::RemoveB2;
        cfg.save_to_file(&path).unwrap();
        sync_applied_continuity_flag(&dir, true).unwrap();
        cfg.lan_continuity_fix = true;
        assert_eq!(read_saved_config(&dir).unwrap(), Some(cfg));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(backup::vault_root_for(&dir)).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn preflight_failure_leaves_web_and_dll_files_byte_for_byte_untouched() {
        let root = std::env::temp_dir().join(format!(
            "bettermipc_preflight_zero_side_effect_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let ver = root.join("6.0.0.39");
        std::fs::create_dir_all(ver.join("dist/static/js")).unwrap();
        std::fs::create_dir_all(ver.join("Plugins")).unwrap();

        let orig_html = b"<html><head></head><body>demo</body></html>".to_vec();
        let orig_js = br#"Object(c.jsxs)("div",{className:IT.a["home-content__top"],children:[Object(c.jsx)(QD,{}),Object(c.jsx)(JD,{}),Object(c.jsx)(sB,{})]})"#.to_vec();
        let orig_dll = b"fixture: original XiaomiPCManager.dll".to_vec();
        std::fs::write(ver.join("dist/index.html"), &orig_html).unwrap();
        std::fs::write(ver.join("dist/static/js/main.js"), &orig_js).unwrap();
        std::fs::write(ver.join("XiaomiPCManager.dll"), &orig_dll).unwrap();

        let mut cfg = SlimmerConfig::all_keep();
        cfg.files_only = true;
        cfg.ui.home_banner = crate::config::UiAction::Hide;

        // 1. 系统级预检失败时，必须在 file_plan.commit() 之前中止，零文件写入
        let err_sys = apply_all_with_system_preflight(
            &ApplyExecutionOptions {
                override_dir: Some(&ver),
                no_kill: true,
                process_mode: ApplyProcessMode::KeepRunning,
                confirmed_resident: None,
                confirmed_version_dir: None,
                cleanup_old_versions: false,
            },
            &cfg,
            |_, _, _| bail!("后台服务/状态预检未通过：模拟 PendingDeleteInScm"),
        )
        .unwrap_err();
        assert!(format!("{err_sys:#}").contains("PendingDeleteInScm"));
        assert_eq!(
            std::fs::read(ver.join("dist/index.html")).unwrap(),
            orig_html
        );
        assert_eq!(
            std::fs::read(ver.join("dist/static/js/main.js")).unwrap(),
            orig_js
        );
        assert_eq!(
            std::fs::read(ver.join("XiaomiPCManager.dll")).unwrap(),
            orig_dll
        );
        assert!(!ver.join("dist/index.html.orig.bak").exists());
        assert!(!ver.join("dist/bettermipc.js").exists());
        assert!(!ver.join(".bettermipc-patches.json").exists());

        // 2. 离线真实 apply_all_with_cleanup 遇到未收敛 PendingOp 文件冲突时同样零副作用中止
        std::fs::write(ver.join("Plugins/PluginNetProtect.dll"), b"live").unwrap();
        std::fs::write(
            ver.join("Plugins/PluginNetProtect.dll.disabled"),
            b"disabled",
        )
        .unwrap();
        let vault = backup::vault_root_for(&ver);
        std::fs::create_dir_all(&vault).unwrap();
        let st = services::ServicePruneState {
            source_version: Some("6.0.0.39".into()),
            pending_ops: vec![services::PendingOp::RenamePlugin {
                rel_path: r"Plugins\PluginNetProtect.dll".into(),
            }],
            ..Default::default()
        };
        std::fs::write(
            vault.join("service_prune_state.json"),
            serde_json::to_vec_pretty(&st).unwrap(),
        )
        .unwrap();

        let err_disk = apply_all_with_cleanup(Some(&ver), &cfg, true, false).unwrap_err();
        assert!(format!("{err_disk:#}").contains(".disabled"));
        assert_eq!(
            std::fs::read(ver.join("dist/index.html")).unwrap(),
            orig_html
        );
        assert_eq!(
            std::fs::read(ver.join("dist/static/js/main.js")).unwrap(),
            orig_js
        );
        assert_eq!(
            std::fs::read(ver.join("XiaomiPCManager.dll")).unwrap(),
            orig_dll
        );
        assert!(!ver.join("dist/index.html.orig.bak").exists());
        assert!(!ver.join("dist/bettermipc.js").exists());
        assert!(!ver.join(".bettermipc-patches.json").exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resident_process_selection_covers_plugins_and_excludes_protected() {
        let mut plugin_only = SlimmerConfig::all_keep();
        plugin_only.services.cleaner_boost = ServiceMode::RemoveB2;
        assert!(!plugin_only.services.has_b2_win_services());
        let names = resident_process_names_for(&plugin_only, None);
        assert!(names.contains(&"XiaomiPcHost.exe"));
        assert!(names.contains(&"XiaomiPCManager.exe"));

        let recommended = SlimmerConfig::recommended_remove();
        let all_names = resident_process_names_for(&recommended, None);
        assert!(all_names.contains(&"XiaomiPcHost.exe"));
        for protected in process::NEVER_KILL_PROCESSES {
            assert!(
                !all_names.iter().any(|n| n.eq_ignore_ascii_case(protected)),
                "驻留候选绝不可包含受保护核心进程 {protected}: {all_names:?}"
            );
            assert!(
                !ALL_SERVICE_RESIDENT_PROCESSES
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(protected)),
                "全局常驻清单绝不可包含受保护核心进程 {protected}"
            );
        }
    }

    #[test]
    fn confirmed_resident_allowlist_rejects_unexpected_new_process_without_mutating() {
        let allowed_pool = ["XiaomiPCManager.exe", "XiaomiPcHost.exe", "XaAppStore.exe"];
        let confirmed = vec!["XiaomiPCManager.exe".to_string()];

        let ok = filter_confirmed_resident_targets(
            &["xiaomipcmanager.exe".to_string()],
            &allowed_pool,
            &confirmed,
        )
        .unwrap();
        assert_eq!(ok, vec!["XiaomiPCManager.exe"]);

        let err = filter_confirmed_resident_targets(
            &[
                "XiaomiPCManager.exe".to_string(),
                "XiaomiPcHost.exe".to_string(),
            ],
            &allowed_pool,
            &confirmed,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("XiaomiPcHost.exe"));
        assert!(format!("{err:#}").contains("不在原确认清单"));
    }

    #[cfg(windows)]
    #[test]
    fn apply_blocks_before_file_plan_commit_when_plugins_data_rubbish_db_is_locked() {
        use std::os::windows::fs::OpenOptionsExt;

        let root = std::env::temp_dir().join(format!(
            "bettermipc_ops_locked_precommit_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let ver = root.join("6.0.0.39");
        std::fs::create_dir_all(ver.join("dist/static/js")).unwrap();
        std::fs::create_dir_all(ver.join(r"Plugins\data")).unwrap();

        let orig_html = b"<html><head></head><body>demo</body></html>".to_vec();
        let orig_js = br#"Object(c.jsxs)("div",{className:IT.a["home-content__top"],children:[Object(c.jsx)(QD,{}),Object(c.jsx)(JD,{}),Object(c.jsx)(sB,{})]})"#.to_vec();
        let orig_dll = b"fixture: original XiaomiPCManager.dll".to_vec();
        std::fs::write(ver.join("dist/index.html"), &orig_html).unwrap();
        std::fs::write(ver.join("dist/static/js/main.js"), &orig_js).unwrap();
        std::fs::write(ver.join("XiaomiPCManager.dll"), &orig_dll).unwrap();
        std::fs::write(
            ver.join(r"Plugins\data\bc40176faf25412aba25222375892f17"),
            b"",
        )
        .unwrap();
        std::fs::write(ver.join(r"Plugins\data\rubbish.dat"), b"dat").unwrap();
        std::fs::write(ver.join(r"Plugins\data\rubbish.db"), b"sqlite-live").unwrap();
        std::fs::write(ver.join(r"Plugins\data\rubbish_template.db"), b"tpl").unwrap();

        let lock_rw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(1 | 2)
            .open(ver.join(r"Plugins\data\rubbish.db"))
            .unwrap();

        let mut cfg = SlimmerConfig::all_keep();
        cfg.files_only = true;
        cfg.ui.home_banner = crate::config::UiAction::Hide;
        cfg.services.cleaner_boost = ServiceMode::RemoveB2;

        let err = apply_all(Some(&ver), &cfg, true).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains(r"Plugins\data\rubbish.db"), "{msg}");
        assert!(
            !msg.contains("--kill-resident") && !msg.contains("结束所列进程"),
            "离线模式占用提示不得建议结束系统进程: {msg}"
        );
        assert_eq!(
            std::fs::read(ver.join("dist/index.html")).unwrap(),
            orig_html
        );
        assert_eq!(
            std::fs::read(ver.join("dist/static/js/main.js")).unwrap(),
            orig_js
        );
        assert_eq!(
            std::fs::read(ver.join("XiaomiPCManager.dll")).unwrap(),
            orig_dll
        );
        assert!(!ver.join("dist/index.html.orig.bak").exists());
        assert!(!ver.join("dist/bettermipc.js").exists());
        assert!(!ver.join(".bettermipc-patches.json").exists());
        assert!(!backup::vault_root_for(&ver).exists());
        for f in [
            "bc40176faf25412aba25222375892f17",
            "rubbish.dat",
            "rubbish.db",
            "rubbish_template.db",
        ] {
            assert!(ver.join(r"Plugins\data").join(f).is_file(), "{f}");
        }
        drop(lock_rw);

        apply_all(Some(&ver), &cfg, true).unwrap();
        assert!(!ver.join(r"Plugins\data").exists());
        assert!(
            backup::vault_root_for(&ver)
                .join(r"files\Plugins\data\rubbish.db")
                .is_file()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn background_opt_compat_lock_precommit_purge_protection_runtime_gates_and_upgrade() {
        use std::os::windows::fs::OpenOptionsExt;

        // 1. 旧 JSON 兼容与预设默认保留
        let legacy_json = serde_json::json!({
            "ui": SlimmerConfig::recommended_remove().ui,
            "services": SlimmerConfig::recommended_remove().services,
            "lan_continuity_fix": true,
            "files_only": false
        });
        let parsed: SlimmerConfig = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(
            parsed.background_opt,
            crate::config::BackgroundOptConfig::all_keep()
        );
        for preset in [
            SlimmerConfig::recommended_remove(),
            SlimmerConfig::conservative_hide(),
            SlimmerConfig::all_keep(),
        ] {
            assert!(!preset.background_opt.any_active());
        }

        // 2. 锁定 XiaomiPcHost.exe 与 PluginGesture.dll 须在 file_plan.commit() 之前拦截，零文件写入
        // （离线无外部样本夹具使用 6.0.0.39，保持 6.0.2.30 / 6.0.2.47 严格出厂原件 SHA-256 校验强度不变）
        let root = std::env::temp_dir().join(format!(
            "bettermipc_ops_bg_opt_suite_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let ver = root.join("6.0.0.39");
        std::fs::create_dir_all(ver.join("dist/static/js")).unwrap();
        std::fs::create_dir_all(ver.join("Plugins")).unwrap();
        let orig_html = b"<html><head></head><body>demo</body></html>".to_vec();
        let orig_js = br#"Object(c.jsxs)("div",{className:IT.a["home-content__top"],children:[Object(c.jsx)(QD,{}),Object(c.jsx)(JD,{}),Object(c.jsx)(sB,{})]})"#.to_vec();
        let orig_dll = b"fixture: original XiaomiPCManager.dll".to_vec();
        std::fs::write(ver.join("dist/index.html"), &orig_html).unwrap();
        std::fs::write(ver.join("dist/static/js/main.js"), &orig_js).unwrap();
        std::fs::write(ver.join("XiaomiPCManager.dll"), &orig_dll).unwrap();
        std::fs::write(ver.join("XiaomiPcHost.exe"), b"pchost-bytes").unwrap();
        std::fs::write(ver.join("XiaomiHost.exe"), b"core-host-bytes").unwrap();
        std::fs::write(ver.join(r"Plugins\PluginGesture.dll"), b"gesture-bytes").unwrap();
        std::fs::write(ver.join("XaAppStore.exe"), b"appstore-bytes").unwrap();

        let lock_pchost = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(1 | 2)
            .open(ver.join("XiaomiPcHost.exe"))
            .unwrap();
        let mut cfg = SlimmerConfig::all_keep();
        cfg.files_only = true;
        cfg.ui.home_banner = crate::config::UiAction::Hide;
        cfg.services.app_store_bundle = ServiceMode::RemoveB2;
        cfg.background_opt.disable_pchost = true;
        cfg.background_opt.disable_gesture = true;

        let err = apply_all(Some(&ver), &cfg, true).unwrap_err();
        assert!(format!("{err:#}").contains("XiaomiPcHost.exe"), "{err:#}");
        assert_eq!(
            std::fs::read(ver.join("dist/index.html")).unwrap(),
            orig_html
        );
        assert!(!backup::vault_root_for(&ver).exists());
        drop(lock_pchost);

        let lock_gesture = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(1 | 2)
            .open(ver.join(r"Plugins\PluginGesture.dll"))
            .unwrap();
        let err_g = apply_all(Some(&ver), &cfg, true).unwrap_err();
        assert!(
            format!("{err_g:#}").contains("PluginGesture.dll"),
            "{err_g:#}"
        );
        assert_eq!(
            std::fs::read(ver.join("dist/index.html")).unwrap(),
            orig_html
        );
        assert!(!backup::vault_root_for(&ver).exists());
        drop(lock_gesture);

        // 3. 解锁后应用成功：XiaomiPcHost.exe 隔离、PluginGesture.dll 停用、XiaomiHost.exe 完好
        apply_all(Some(&ver), &cfg, true).unwrap();
        assert!(!ver.join("XiaomiPcHost.exe").exists());
        assert!(ver.join("XiaomiHost.exe").is_file());
        assert!(ver.join(r"Plugins\PluginGesture.dll.disabled").is_file());
        let vault = backup::vault_root_for(&ver);
        assert!(vault.join(r"files\XiaomiPcHost.exe").is_file());
        assert!(vault.join(r"files\XaAppStore.exe").is_file());

        // 4. 清空保险箱必须保护后台优化隔离的 XiaomiPcHost.exe，且绝不误报未登记孤儿！
        let plan = preview_purge(Some(&ver)).unwrap();
        let summary = plan.summary();
        assert!(summary.contains("XaAppStore.exe"), "{summary}");
        assert!(
            summary.contains("受保护未纳入本次清空") && summary.contains("XiaomiPcHost.exe"),
            "{summary}"
        );
        confirm_purge(&plan).unwrap();
        assert!(!vault.join(r"files\XaAppStore.exe").exists());
        assert!(
            vault.join(r"files\XiaomiPcHost.exe").is_file(),
            "清空保险箱绝不可删除后台优化隔离的 XiaomiPcHost.exe"
        );

        // 5. 运行时入口门禁拒绝离线副本与未登记路径
        assert!(inspect_runtime(Some(&ver), true).is_err());
        assert!(trim_webview_runtime(Some(&ver), true).is_err());
        assert!(inspect_runtime(Some(&ver), false).is_err());
        assert!(trim_webview_runtime(Some(&ver), false).is_err());

        // 6. 跨版本升级触发隔离门禁且含 background_opt 记录可完整归档快照
        let prep = upgrade::inspect(Some(&ver), true).unwrap();
        assert_eq!(
            prep.action,
            Some(upgrade::Action::Prepare),
            "{}",
            prep.summary()
        );
        upgrade::execute(
            Some(&ver),
            true,
            upgrade::Action::Prepare,
            &prep.confirmation,
        )
        .unwrap();

        let ver47 = root.join("6.0.2.47");
        std::fs::create_dir_all(ver47.join("dist/static/js")).unwrap();
        std::fs::write(ver47.join("dist/index.html"), &orig_html).unwrap();
        let st47 = detect_status(Some(&ver47)).unwrap();
        assert!(st47.upgrade_required);

        // 7. 回到 6.0.0.39 执行完整还原，XiaomiPcHost.exe 与 PluginGesture.dll 完整恢复
        revert_all(Some(&ver), true, true).unwrap();
        assert!(ver.join("XiaomiPcHost.exe").is_file());
        assert!(ver.join(r"Plugins\PluginGesture.dll").is_file());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_process_mode_guards_reject_offline_no_kill_and_dir_drift() {
        let root =
            std::env::temp_dir().join(format!("bettermipc_ops_mode_guards_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ver_a = root.join("6.0.2.30");
        let ver_b = root.join("6.0.2.47");
        std::fs::create_dir_all(ver_a.join("dist")).unwrap();
        std::fs::create_dir_all(ver_b.join("dist")).unwrap();

        let mut offline_cfg = SlimmerConfig::all_keep();
        offline_cfg.files_only = true;
        for mode in [
            ApplyProcessMode::KillAllInVersionDir,
            ApplyProcessMode::KillResidentProtected,
        ] {
            let err =
                apply_all_with_process_mode(Some(&ver_a), &offline_cfg, false, mode, None, false)
                    .unwrap_err();
            assert!(
                format!("{err:#}").contains("离线副本模式"),
                "离线模式必须拒绝 {mode:?}: {err:#}"
            );
        }

        let online_cfg = SlimmerConfig::all_keep();
        for mode in [
            ApplyProcessMode::KillAllInVersionDir,
            ApplyProcessMode::KillResidentProtected,
        ] {
            let err =
                apply_all_with_process_mode(Some(&ver_a), &online_cfg, true, mode, None, false)
                    .unwrap_err();
            assert!(
                format!("{err:#}").contains("--no-kill"),
                "--no-kill 必须拒绝 {mode:?}: {err:#}"
            );
        }

        // 目录锁定校验：预览目录与实际执行目录不同时必须拒绝
        assert!(verify_confirmed_version_dir(&ver_a, &ver_a).is_ok());
        let drift_err = verify_confirmed_version_dir(&ver_b, &ver_a).unwrap_err();
        assert!(
            format!("{drift_err:#}").contains("目标版本目录已发生变化"),
            "{drift_err:#}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn post_confirm_pcyyb_and_handoff_svc_rejected_by_protected_mode_but_handled_by_kill_all() {
        use std::io::{BufRead, BufReader};
        use std::process::{Child, Command, Stdio};

        struct ChildGuard(Option<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        fn spawn_fake(exe: &Path) -> ChildGuard {
            let mut child = Command::new(exe)
                .args([
                    "--exact",
                    "infra::process::tests::_sleep_helper_for_process_tests",
                    "--nocapture",
                ])
                .env("BETTERMIPC_TEST_SLEEP_CHILD", "1")
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("拉起测试子进程失败");
            let stdout = child.stdout.take().unwrap();
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0);
                if line.trim() == "READY" {
                    break;
                }
            }
            ChildGuard(Some(child))
        }

        let root = std::env::temp_dir().join(format!(
            "bettermipc_ops_pcyyb_handoff_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let ver = root.join("6.0.2.30");
        let share = ver.join("MiSmartShare");
        let handoff = share.join("handoff");
        std::fs::create_dir_all(&handoff).unwrap();

        let self_exe = std::env::current_exe().unwrap();
        let dist_svc_exe = share.join("dist_service.exe");
        let distributed_exe = share.join("DistributedService.exe");
        let pcyyb_exe = share.join("PcyybAssistant.exe");
        let handoff_exe = handoff.join("handoff_svc.exe");
        for dst in [&dist_svc_exe, &distributed_exe, &pcyyb_exe, &handoff_exe] {
            std::fs::copy(&self_exe, dst).unwrap();
        }

        // 阶段 1：预览确认时，目录内仅有 DistributedService.exe 与 dist_service.exe
        let mut g_dist = spawn_fake(&dist_svc_exe);
        let mut g_distributed = spawn_fake(&distributed_exe);
        let cfg = SlimmerConfig::recommended_remove();
        let pre_targets = detect_apply_running_targets_in_dir(&ver, &cfg).unwrap();
        assert_eq!(
            pre_targets.resident_processes,
            vec![
                "DistributedService.exe".to_string(),
                "dist_service.exe".to_string()
            ]
        );

        // 阶段 2：用户点击确认后、正式执行前，目录内新拉起 PcyybAssistant.exe 与 handoff_svc.exe
        let mut g_pcyyb = spawn_fake(&pcyyb_exe);
        let mut g_handoff = spawn_fake(&handoff_exe);

        // 旧保护模式（--kill-resident / 仅结束非互联进程）必须保留严格原名单拒绝逻辑，不得结束新出现的进程！
        let resident_names = resident_process_names_for(&cfg, None);
        let live_resident = process::list_running_in_dir(&ver, &resident_names).unwrap();
        let protected_err = filter_confirmed_resident_targets(
            &live_resident,
            &resident_names,
            &pre_targets.resident_processes,
        )
        .unwrap_err();
        let msg = format!("{protected_err:#}");
        assert!(msg.contains("PcyybAssistant.exe"), "{msg}");
        assert!(msg.contains("handoff_svc.exe"), "{msg}");
        assert!(msg.contains("不在原确认清单"), "{msg}");
        assert!(g_pcyyb.0.as_mut().unwrap().try_wait().unwrap().is_none());
        assert!(g_handoff.0.as_mut().unwrap().try_wait().unwrap().is_none());

        // 新全部模式按已确认版本目录处理执行时全部及新增进程，不再调用旧名单拦截
        verify_confirmed_version_dir(&ver, &pre_targets.version_dir).unwrap();
        let report = process::terminate_all_in_dir(&ver, &[]).unwrap();
        assert!(report.errors.is_empty(), "{report:?}");
        let killed = report.terminated_unique_names();
        for name in [
            "DistributedService.exe",
            "dist_service.exe",
            "PcyybAssistant.exe",
            "handoff_svc.exe",
        ] {
            assert!(
                killed.iter().any(|n| n.eq_ignore_ascii_case(name)),
                "全部模式应按已确认目录结束 {name}: {killed:?}"
            );
        }
        assert!(g_dist.0.as_mut().unwrap().try_wait().unwrap().is_some());
        assert!(
            g_distributed
                .0
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_some()
        );
        assert!(g_pcyyb.0.as_mut().unwrap().try_wait().unwrap().is_some());
        assert!(g_handoff.0.as_mut().unwrap().try_wait().unwrap().is_some());

        drop(g_dist);
        drop(g_distributed);
        drop(g_pcyyb);
        drop(g_handoff);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn only_old_protected_processes_running_still_discovered_and_lock_diagnostics_stay_honest() {
        use std::io::{BufRead, BufReader};
        use std::process::{Child, Command, Stdio};

        struct ChildGuard(Option<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        fn spawn_with_env(
            exe: &Path,
            helper: &str,
            env_k: &str,
            env_v: &std::ffi::OsStr,
        ) -> ChildGuard {
            let mut child = Command::new(exe)
                .args(["--exact", helper, "--nocapture"])
                .env(env_k, env_v)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("拉起测试子进程失败");
            let stdout = child.stdout.take().unwrap();
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0);
                if line.trim() == "READY" {
                    break;
                }
            }
            ChildGuard(Some(child))
        }

        let root = std::env::temp_dir().join(format!(
            "bettermipc_ops_prot_only_diag_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let ver = root.join("6.0.2.30");
        std::fs::create_dir_all(&ver).unwrap();

        let self_exe = std::env::current_exe().unwrap();
        let host_exe = ver.join("XiaomiHost.exe");
        let svc_exe = ver.join("XiaomiService.exe");
        let locked_dll = ver.join("AppShorePlugs.dll");
        std::fs::copy(&self_exe, &host_exe).unwrap();
        std::fs::copy(&self_exe, &svc_exe).unwrap();
        std::fs::write(&locked_dll, b"dll-bytes").unwrap();

        // 1. 仅运行旧保护名单进程（XiaomiHost.exe 与 XiaomiService.exe）时，
        // 旧 resident_processes 为空，但 detect_apply_running_targets_in_dir 必须检出以触发 GUI 弹窗！
        let g_host = spawn_with_env(
            &host_exe,
            "infra::process::tests::_lock_file_helper_for_process_tests",
            "BETTERMIPC_TEST_LOCK_FILE",
            locked_dll.as_os_str(),
        );
        let g_svc = spawn_with_env(
            &svc_exe,
            "infra::process::tests::_sleep_helper_for_process_tests",
            "BETTERMIPC_TEST_SLEEP_CHILD",
            std::ffi::OsStr::new("1"),
        );
        let host_pid = g_host.0.as_ref().unwrap().id();

        let cfg = SlimmerConfig::recommended_remove();
        let targets = detect_apply_running_targets_in_dir(&ver, &cfg).unwrap();
        assert!(
            targets.resident_processes.is_empty(),
            "旧保护名单进程不应落入旧 resident_processes"
        );
        assert!(
            !targets.is_empty(),
            "即使仅运行旧保护名单进程，新探测也必须非空以触发 GUI 确认弹窗"
        );
        assert_eq!(
            targets.all_processes,
            vec![
                "XiaomiHost.exe".to_string(),
                "XiaomiService.exe".to_string()
            ]
        );
        assert_eq!(targets.protected_processes, targets.all_processes);

        // 2. 真实锁未解时的诊断信息必须：
        // - 报告 Restart Manager 真实锁持有者 PID
        // - 保留已结束进程、错误、受保护未停服跳过及服务恢复记录
        // - 明确将“当前目录运行进程”标注为仅运行观察，绝不把运行名单当成锁持有者
        let mut diag = UnlockSessionDiagnostics {
            suspended_services: vec!["micont_service".into()],
            uncertain_stop_services: vec![],
            resurgent_service_notes: vec![],
            service_stop_errors: vec!["临时停止服务 XiaomiService 失败: 模拟超时".into()],
            service_skipped_notes: vec![],
            protected_process_skips: vec![
                "XiaomiService.exe：SCM 停服失败，禁止强杀绕过保护".into(),
            ],
            terminated_processes: vec!["XiaomiPCManager.exe".into()],
            remaining_processes: vec!["XiaomiService.exe".into()],
            process_kill_errors: vec!["打开测试进程失败: AccessDenied".into()],
            respawned_exes: vec![],
        };
        let lock_plan = ApplyLockCheckPlan {
            strict_rel_paths: &["AppShorePlugs.dll".to_string()],
            osd_b2_move_rel_paths: &[],
            extra_dirs: &[],
            files_only: false,
            process_mode: ApplyProcessMode::KeepRunning,
            osd_b2_enabled: false,
        };
        let mut dummy_logs = Vec::new();
        let lock_err = ensure_planned_paths_unlocked_for_apply(
            &ver,
            &lock_plan,
            None,
            &mut diag,
            &mut dummy_logs,
        )
        .unwrap_err();
        // 先于恢复服务采集锁持有者与目录运行快照
        let snapshot = capture_lock_snapshot(&ver, &lock_err, false);
        let restore_rep = service_suspend::ServiceRestoreReport {
            restarted: vec!["micont_service".into()],
            errors: vec!["恢复启动服务 BrokenSvc 失败: 模拟启动失败".into()],
            ..Default::default()
        };
        let msg = build_lock_failure_message(&LockFailureContext {
            locked: &lock_err,
            snapshot: &snapshot,
            files_only: false,
            process_mode: ApplyProcessMode::KillAllInVersionDir,
            op_label: "提交文件补丁与后台组件变更",
            diag: &diag,
            restore_report: Some(&restore_rep),
        });
        assert!(msg.contains("AppShorePlugs.dll"), "{msg}");
        assert!(
            msg.contains(&format!("PID={host_pid}")),
            "应包含 Restart Manager 查到的真实占用 PID={host_pid}: {msg}"
        );
        assert!(msg.contains("XiaomiPCManager.exe"), "{msg}");
        assert!(
            msg.contains("本轮终止后目录内仍未退出的目标：XiaomiService.exe"),
            "{msg}"
        );
        assert!(msg.contains("AccessDenied"), "{msg}");
        assert!(msg.contains("禁止强杀绕过保护"), "{msg}");
        assert!(
            msg.contains("已按依赖顺序恢复临时停止的版本目录服务: micont_service"),
            "{msg}"
        );
        assert!(
            msg.contains("存在恢复失败项") && !msg.contains("应恢复的服务已自动恢复"),
            "有恢复失败时绝不可无条件宣称服务已自动恢复: {msg}"
        );
        assert!(
            !msg.contains("未修改任何文件、备份或系统服务"),
            "本轮已临时停止服务时不得宣称未修改系统服务: {msg}"
        );
        assert!(
            msg.contains("仅中止前运行观察，不等同于上述文件的实际锁持有者"),
            "不得把目录运行名单当成锁持有者: {msg}"
        );

        drop(g_host);
        drop(g_svc);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn early_precommit_error_explicitly_reports_service_restore_and_diagnostics() {
        let diag = UnlockSessionDiagnostics {
            suspended_services: vec!["handoff_service".into(), "micont_service".into()],
            uncertain_stop_services: vec!["XiaomiService".into()],
            resurgent_service_notes: vec![],
            service_stop_errors: vec!["临时停止服务 XiaomiService 失败: 模拟错误".into()],
            service_skipped_notes: vec!["跳过外部依赖服务".into()],
            protected_process_skips: vec!["XiaomiService.exe：禁止强杀绕过保护".into()],
            terminated_processes: vec!["XiaomiHost.exe".into()],
            remaining_processes: vec!["XiaomiService.exe".into()],
            process_kill_errors: vec!["模拟终止失败".into()],
            respawned_exes: vec![],
        };
        let restore_rep = service_suspend::ServiceRestoreReport {
            restarted: vec!["micont_service".into(), "handoff_service".into()],
            errors: vec!["恢复启动服务 ExtraSvc 失败: 模拟启动超时".into()],
            ..Default::default()
        };
        let err = format_early_precommit_failure(
            anyhow::anyhow!("模拟预提交阶段普通提前报错（如窗口关闭或路径规划失败）"),
            &diag,
            Some(&restore_rep),
        );
        let text = format!("{err:#}");
        assert!(text.contains("模拟预提交阶段普通提前报错"), "{text}");
        assert!(text.contains("提前中止时的解锁与服务恢复记录"), "{text}");
        assert!(
            text.contains(
                "已按依赖顺序恢复临时停止的版本目录服务: micont_service → handoff_service"
            ),
            "{text}"
        );
        assert!(text.contains("恢复启动服务 ExtraSvc 失败"), "{text}");
        assert!(text.contains("XiaomiHost.exe"), "{text}");
        assert!(text.contains("禁止强杀绕过保护"), "{text}");
        assert!(
            text.contains("本轮终止后目录内仍未退出的目标：XiaomiService.exe"),
            "{text}"
        );
        assert!(text.contains("状态未决的服务"), "{text}");
    }

    #[cfg(windows)]
    #[test]
    fn lock_snapshot_before_service_restore_prevents_misattribution_of_restarted_host() {
        use std::io::{BufRead, BufReader};
        use std::process::{Child, Command, Stdio};

        struct ChildGuard(Option<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        fn spawn_with_env(
            exe: &Path,
            helper: &str,
            env_k: &str,
            env_v: &std::ffi::OsStr,
        ) -> ChildGuard {
            let mut child = Command::new(exe)
                .args(["--exact", helper, "--nocapture"])
                .env(env_k, env_v)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("拉起测试子进程失败");
            let stdout = child.stdout.take().unwrap();
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0);
                if line.trim() == "READY" {
                    break;
                }
            }
            ChildGuard(Some(child))
        }

        let root = std::env::temp_dir().join(format!(
            "bettermipc_ops_pre_restore_snap_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let ver = root.join("6.0.2.30");
        let ext = root.join("external_holder");
        std::fs::create_dir_all(&ver).unwrap();
        std::fs::create_dir_all(&ext).unwrap();

        let self_exe = std::env::current_exe().unwrap();
        let ext_holder_exe = ext.join("ExternalLocker.exe");
        let restarted_host_exe = ver.join("XiaomiHost.exe");
        let locked_dll = ver.join("AppShorePlugs.dll");
        std::fs::copy(&self_exe, &ext_holder_exe).unwrap();
        std::fs::copy(&self_exe, &restarted_host_exe).unwrap();
        std::fs::write(&locked_dll, b"dll-bytes").unwrap();

        // 服务仍挂起时：只有目录外程序 ExternalLocker.exe 锁住 AppShorePlugs.dll，目录内尚未重启 XiaomiHost.exe
        let g_ext = spawn_with_env(
            &ext_holder_exe,
            "infra::process::tests::_lock_file_helper_for_process_tests",
            "BETTERMIPC_TEST_LOCK_FILE",
            locked_dll.as_os_str(),
        );
        let ext_pid = g_ext.0.as_ref().unwrap().id();

        let locked_entries = vec![("AppShorePlugs.dll".to_string(), "模拟占用".to_string())];
        // 先采集锁持有者与目录运行快照，再模拟服务恢复导致 XiaomiHost.exe 重新启动并打开文件
        let pre_restore_snap = capture_lock_snapshot(&ver, &locked_entries, false);
        let g_restarted = spawn_with_env(
            &restarted_host_exe,
            "infra::process::tests::_sleep_helper_for_process_tests",
            "BETTERMIPC_TEST_SLEEP_CHILD",
            std::ffi::OsStr::new("1"),
        );
        let restarted_pid = g_restarted.0.as_ref().unwrap().id();

        let diag = UnlockSessionDiagnostics {
            suspended_services: vec!["XiaomiService".into()],
            ..Default::default()
        };
        let restore_rep = service_suspend::ServiceRestoreReport {
            restarted: vec!["XiaomiService".into()],
            ..Default::default()
        };
        let msg = build_lock_failure_message(&LockFailureContext {
            locked: &locked_entries,
            snapshot: &pre_restore_snap,
            files_only: false,
            process_mode: ApplyProcessMode::KillAllInVersionDir,
            op_label: "提交文件补丁与后台组件变更",
            diag: &diag,
            restore_report: Some(&restore_rep),
        });
        assert!(
            msg.contains(&format!("PID={ext_pid}")),
            "先采集快照应准确归因到恢复前的外部锁持有者 PID={ext_pid}: {msg}"
        );
        assert!(
            !msg.contains(&format!("PID={restarted_pid}")),
            "恢复后才重启的宿主 PID={restarted_pid} 绝不可被误归因为锁持有者: {msg}"
        );
        assert!(
            !msg.contains("恢复服务前目标版本目录内仍在运行的进程"),
            "恢复前目录内无运行进程时，不应把恢复后重启的 XiaomiHost.exe 写入恢复前运行观察: {msg}"
        );

        drop(g_restarted);
        drop(g_ext);
        let _ = std::fs::remove_dir_all(&root);
    }
}
