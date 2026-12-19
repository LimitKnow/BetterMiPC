//! 高层操作编排：状态探测、应用全部补丁 (A1+A2+A3+B1/B2+局域网互联修复)、一键完整还原与配置持久化。

use crate::config::{ServiceConfig, ServiceMode, SlimmerConfig, UiConfig};
use crate::infra::{backup, process};
use crate::patches::services::MicontHealth;
use crate::patches::{continuity, services, web_a1, web_a2, wpf_a3};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

pub mod upgrade;

const APPLIED_CONFIG_NAME: &str = "applied_config.json";

const ALL_SERVICE_RESIDENT_PROCESSES: &[&str] = &[
    "XiaomiPCManager.exe",
    "MiSmartShareHost.exe",
    "MiSmartShareDevice.exe",
    "MiSmartShareHandoff.exe",
    "handoff_svc.exe",
    "dist_service.exe",
    "DistributedService.exe",
    "MiPCAudio.exe",
    "MiPlayCastService.exe",
    "MAFSvr.exe",
];

fn resident_process_names_for(cfg: &ServiceConfig) -> Vec<&'static str> {
    if !cfg.has_b2_win_services() {
        return Vec::new();
    }
    let mut names = vec![
        "XiaomiPCManager.exe",
        "MiSmartShareHost.exe",
        "MiSmartShareDevice.exe",
    ];
    if cfg.dist_handoff == ServiceMode::RemoveB2 {
        names.extend([
            "MiSmartShareHandoff.exe",
            "handoff_svc.exe",
            "dist_service.exe",
            "DistributedService.exe",
            "distfile.exe",
            "SambaServer.exe",
        ]);
    }
    if cfg.audio_cast == ServiceMode::RemoveB2 {
        names.extend(["MiPCAudio.exe", "MiPlayCastService.exe", "MAFSvr.exe"]);
    }
    names
}

#[derive(Debug, Clone)]
pub struct InstallStatus {
    pub files_only: bool,
    pub upgrade_required: bool,
    pub isolated_vault: bool,
    pub vault_warning: Option<String>,
    pub version_dir: PathBuf,
    pub version_name: String,
    pub older_versions: Vec<String>,
    pub a1_active: bool,
    pub a2_active: bool,
    pub a3_active: bool,
    pub b1_b2_active: bool,
    pub continuity_active: bool,
    pub continuity_summary: String,
    pub continuity_race_detected: bool,
    pub vaulted_items: usize,
    pub micont_health: MicontHealth,
    pub resident_processes: Vec<String>,
    pub applied_config: Option<SlimmerConfig>,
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
    let foreign = upgrade::foreign_source(
        &version_dir,
        service_state.as_ref().ok().and_then(Option::as_ref),
    )?;
    let upgrade_required = foreign.is_some();
    let mut warnings = Vec::new();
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
    let (b1_b2_active, vaulted_items) = match service_state {
        _ if upgrade_required => (false, 0),
        Ok(Some(svc_state)) => (
            // 仅剩还原后的重启复核记录时，保留恢复提示，避免把它显示为已启用精简。
            svc_state.total_items() > svc_state.awaiting_reboot.len(),
            svc_state.vaulted_version_paths.len() + svc_state.vaulted_old_versions.len(),
        ),
        Ok(None) => (false, 0),
        Err(_) => {
            let disk_items = services::count_vault_disk_items(&version_dir);
            (true, disk_items)
        }
    };

    if !upgrade_required && let Err(err) = services::preflight_revert(&version_dir) {
        warnings.push(format!("{err:#}"));
    }
    let applied_config = if upgrade_required {
        None
    } else {
        read_saved_config(&version_dir)?
    };
    let files_only = applied_config.as_ref().is_some_and(|cfg| cfg.files_only)
        || process::require_install(&version_dir, false).is_err();
    if !upgrade_required
        && !files_only
        && crate::elevate::is_elevated()
        && let Err(err) = services::preflight_revert_system(&version_dir, false)
    {
        warnings.push(format!("{err:#}"));
    }
    let vault_warning = (!warnings.is_empty()).then(|| warnings.join("\n"));
    let resident_processes = if !upgrade_required && !files_only {
        process::list_running_in_dir(&version_dir, ALL_SERVICE_RESIDENT_PROCESSES)
            .unwrap_or_default()
    } else {
        Vec::new()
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
        vault_warning,
        a1_active: web_a1::is_applied(&version_dir),
        a2_active: web_a2::is_patched(&version_dir),
        a3_active: wpf_a3::is_patched(&version_dir),
        b1_b2_active,
        continuity_active,
        continuity_summary,
        continuity_race_detected,
        vaulted_items,
        micont_health,
        resident_processes,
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
    if cfg.files_only || !cfg.services.has_b2_win_services() {
        return Ok(Vec::new());
    }
    let (version_dir, _) = resolve_operation_dir(override_dir, false)?;
    let names = resident_process_names_for(&cfg.services);
    process::list_running_in_dir(&version_dir, &names)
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
    apply_all_with_system_preflight(
        override_dir,
        cfg,
        no_kill,
        kill_resident,
        cleanup_old_versions,
        services::preflight_apply_system,
    )
}

fn apply_all_with_system_preflight<F>(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
    no_kill: bool,
    kill_resident: bool,
    cleanup_old_versions: bool,
    system_preflight: F,
) -> Result<Vec<String>>
where
    F: FnOnce(&Path, &ServiceConfig, bool) -> Result<()>,
{
    let (version_dir, mut older_dirs) = resolve_operation_dir(override_dir, cfg.files_only)?;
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
    read_saved_config(&version_dir)?;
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
    if !no_kill && !cfg.files_only {
        close_affected(&version_dir, Some(cfg), &mut logs)?;
        if cfg.services.has_b2_win_services() {
            let resident_names = resident_process_names_for(&cfg.services);
            let resident = process::list_running_in_dir(&version_dir, &resident_names)?;
            if !resident.is_empty() {
                if kill_resident {
                    let killed = process::terminate_in_dir(&version_dir, &resident_names)?;
                    if !killed.is_empty() {
                        logs.push(format!(
                            "• 已按确认结束目标目录驻留进程以释放句柄/文件占用: {}",
                            killed.join(", ")
                        ));
                        std::thread::sleep(std::time::Duration::from_millis(300));
                    }
                } else {
                    logs.push(format!(
                        "⚠ 检测到目标目录仍有后台/托盘进程运行（{}），直接执行 B2 移除服务易触发待删锁定（DeleteFlag=1）。若服务未完全移除，请先从系统托盘彻底退出小米电脑管家或使用 --kill-resident 重试。",
                        resident.join(", ")
                    ));
                }
            }
        }
    }
    logs.extend(file_plan.commit()?);
    upgrade::record_current(&version_dir, cfg.files_only)?;
    if let Err(err) = apply_services(&version_dir, &older_dirs, cfg, no_kill, blocked, &mut logs) {
        bail!(
            "文件补丁阶段已执行，后续操作未完成。请保留备份和保险箱，核对状态后重试或还原。\n{err:#}\n\n执行记录\n{}",
            logs.join("\n")
        );
    }
    Ok(logs)
}

fn apply_services(
    version_dir: &Path,
    older_dirs: &[PathBuf],
    cfg: &SlimmerConfig,
    no_kill: bool,
    blocked: Option<MicontHealth>,
    logs: &mut Vec<String>,
) -> Result<()> {
    let mut persisted_cfg = cfg.clone();
    if cfg.files_only {
        persisted_cfg.lan_continuity_fix = false;
    } else if cfg.lan_continuity_fix {
        logs.extend(continuity::revert_services_before_reapply(version_dir)?);
    } else {
        logs.extend(continuity::apply(version_dir, false, false, false)?);
    }
    logs.extend(services::apply(
        version_dir,
        older_dirs,
        &cfg.services,
        cfg.files_only,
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

    if !cfg.files_only {
        let micont = services::detect_micont_health();
        if micont.is_broken() {
            logs.push(format!(
                "⚠ [核心互联体检] 检测到 micont_service 异常：{} —— 建议在「2. 后台服务与互联」页点击「一键修复互联服务」或运行 BetterMiPC_CLI repair-micont。",
                micont.summary_text()
            ));
        }
    }

    logs.push(
        if cfg.files_only {
            "★ 离线副本处理完成，未操作系统服务。"
        } else {
            "★ 本次处理结束，请查看上方跳过、冲突和待重启提示。"
        }
        .into(),
    );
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
    if files_only {
        continuity::load_state_checked(&version_dir)?;
    } else {
        continuity::preflight_guard(&version_dir, false)
            .context("登录守护任务还原预检失败，尚未关闭程序或还原文件、后台服务")?;
    }
    let file_plan = crate::infra::file_plan::prepare(&version_dir, None)?;
    // 旧工具仅在部分后台状态中写入版本。还原会清除该状态，先为现有非空保险箱保留归属。
    if backup::vault_root_for(&version_dir).is_dir()
        && (services::load_state_checked(&version_dir)?.is_some()
            || !continuity::load_state_checked(&version_dir)?.is_empty()
            || read_saved_config(&version_dir)?.is_some())
    {
        upgrade::record_current(&version_dir, files_only)?;
    }
    let mut logs = vec![format!("▶ 开始还原: {}", version_dir.display())];
    if !no_kill && !files_only {
        close_affected(&version_dir, None, &mut logs)?;
    }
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
            "部分服务/计划任务/文件还原失败（已保留 {} 项服务与 {} 项互联修复状态供重试）：\n{}\n\n失败明细：\n{}",
            svc_out.remaining.total_items(),
            usize::from(!cont_remaining.is_empty()),
            logs.join("\n"),
            failures.join("\n")
        );
    }

    if svc_out.remaining.is_empty() && cont_remaining.is_empty() {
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
            "• 已完成部分还原，尚有 {} 项后台或文件记录与 {} 份互联状态。请核对日志，待重启项需重启后重试。",
            svc_out.remaining.total_items(),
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
        let err_sys =
            apply_all_with_system_preflight(Some(&ver), &cfg, true, false, false, |_, _, _| {
                bail!("后台服务/状态预检未通过：模拟 PendingDeleteInScm")
            })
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
}
