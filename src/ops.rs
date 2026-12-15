//! 高层操作编排：状态探测、应用全部补丁 (A1+A2+A3+B1/B2+局域网互联修复)、一键完整还原与配置持久化。

use crate::config::SlimmerConfig;
use crate::infra::{backup, process};
use crate::patches::services::MicontHealth;
use crate::patches::{continuity, services, web_a1, web_a2, wpf_a3};
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

const APPLIED_CONFIG_NAME: &str = "applied_config.json";

#[derive(Debug, Clone)]
pub struct InstallStatus {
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
    pub applied_config: Option<SlimmerConfig>,
}

fn applied_config_path(version_dir: &Path) -> PathBuf {
    backup::vault_root_for(version_dir).join(APPLIED_CONFIG_NAME)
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
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()))
        .collect();

    let (b1_b2_active, vaulted_items) = match services::load_state_checked(&version_dir) {
        Ok(Some(svc_state)) => (
            !svc_state.is_empty(),
            svc_state.vaulted_version_paths.len() + svc_state.vaulted_old_versions.len(),
        ),
        Ok(None) => (false, 0),
        Err(_) => {
            let disk_items = services::count_vault_disk_items(&version_dir);
            (true, disk_items)
        }
    };

    let cont_st = continuity::detect_status(&version_dir);
    let continuity_active = cont_st.service_configured && cont_st.logon_task_installed;

    let applied_config = SlimmerConfig::load_from_file(&applied_config_path(&version_dir)).ok();
    let micont_health = services::detect_micont_health();

    Ok(InstallStatus {
        a1_active: web_a1::is_applied(&version_dir),
        a2_active: web_a2::is_patched(&version_dir),
        a3_active: wpf_a3::is_patched(&version_dir),
        b1_b2_active,
        continuity_active,
        continuity_summary: cont_st.summary,
        continuity_race_detected: cont_st.boot_race_detected,
        vaulted_items,
        micont_health,
        version_dir,
        version_name,
        older_versions,
        applied_config,
    })
}

pub fn apply_all(
    override_dir: Option<&Path>,
    cfg: &SlimmerConfig,
    no_kill: bool,
) -> Result<Vec<String>> {
    let (version_dir, older_dirs) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    services::preflight_vault_and_state(&version_dir)?;

    let mut logs = vec![format!(
        "▶ 目标版本目录: {}",
        version_dir.display()
    )];

    if !no_kill && !cfg.files_only {
        let mut procs: Vec<&str> = process::PROC_UI_SHELL.to_vec();
        procs.extend_from_slice(process::PROC_OPTIONAL_SMARTSHARE);
        let killed = process::kill_by_names(&procs);
        if killed > 0 {
            logs.push(format!("• 已关闭 {killed} 个相关运行进程以解除文件占用"));
        }
    }

    // 1. A1: Web 入口外挂自适应布局与隐藏层
    logs.extend(web_a1::apply(&version_dir, &cfg.ui)?);

    // 2. A2: main.js 源码级剔除（仅对设为 Remove 的项生效；若全非 Remove 自动恢复干净 main.js）
    logs.extend(web_a2::apply(&version_dir, &cfg.ui)?);

    // 3. A3: XiaomiPCManager.dll 控制中心 BAML/高度收紧 + .NET 8 IL 桩
    logs.extend(wpf_a3::apply(&version_dir, &cfg.ui, &cfg.services)?);

    // 4 & 5. 编排服务治理 (B1/B2) 与双层局域网互联修复，防止切预设时互相覆盖或对损坏服务误配置：
    let mut persisted_cfg = cfg.clone();
    if cfg.lan_continuity_fix {
        let micont_pre = if cfg.files_only {
            None
        } else {
            Some(services::detect_micont_health())
        };
        let blocked_for_repair = matches!(
            micont_pre,
            Some(
                MicontHealth::Missing
                    | MicontHealth::MarkedForDelete { .. }
                    | MicontHealth::PendingReboot { .. }
                    | MicontHealth::Unknown(_)
            )
        );
        if blocked_for_repair {
            if !cfg.files_only {
                logs.extend(continuity::revert_services_before_reapply(&version_dir)?);
            }
            logs.extend(services::apply(
                &version_dir,
                &older_dirs,
                &cfg.services,
                cfg.files_only,
            )?);
            persisted_cfg.lan_continuity_fix = false;
            logs.push(format!(
                "⚠ [局域网互联修复] 检测到 micont_service 当前处于异常/待删/待重启态（{}），已先跳过双层自愈；请先点击「一键修复互联服务」或运行 BetterMiPC_CLI repair-micont 后再启用双层自愈。",
                micont_pre.map(|h| h.summary_text()).unwrap_or_default()
            ));
        } else {
            if !cfg.files_only {
                logs.extend(continuity::revert_services_before_reapply(&version_dir)?);
            }
            logs.extend(services::apply(
                &version_dir,
                &older_dirs,
                &cfg.services,
                cfg.files_only,
            )?);
            logs.extend(continuity::apply(
                &version_dir,
                true,
                cfg.files_only,
                !no_kill,
            )?);
        }
    } else {
        logs.extend(continuity::apply(
            &version_dir,
            false,
            cfg.files_only,
            false,
        )?);
        logs.extend(services::apply(
            &version_dir,
            &older_dirs,
            &cfg.services,
            cfg.files_only,
        )?);
    }

    // 持久化当前生效配置，下次启动 GUI 自动回显
    backup::ensure_trusted_vault_dir(&backup::vault_root_for(&version_dir))?;
    persisted_cfg.save_to_file(&applied_config_path(&version_dir))?;

    if !cfg.files_only {
        let micont = services::detect_micont_health();
        if micont.is_broken() {
            logs.push(format!(
                "⚠ [核心互联体检] 检测到 micont_service 异常：{} —— 建议在「2. 后台服务与互联」页点击「一键修复互联服务」或运行 BetterMiPC_CLI repair-micont。",
                micont.summary_text()
            ));
        }
    }

    logs.push("★ 全部修改已完成！请重新打开小米电脑管家查看新界面（核心互联：妙享桌面 / 小米互传 / 跨端剪贴板已全程锁定保护）。".into());
    Ok(logs)
}

pub fn revert_all(
    override_dir: Option<&Path>,
    files_only: bool,
    no_kill: bool,
) -> Result<Vec<String>> {
    let (version_dir, _) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    services::preflight_revert(&version_dir)?;

    let mut logs = vec![format!(
        "▶ 开始一键完整还原: {}",
        version_dir.display()
    )];

    if !no_kill && !files_only {
        let mut procs: Vec<&str> = process::PROC_UI_SHELL.to_vec();
        procs.extend_from_slice(process::PROC_OPTIONAL_SMARTSHARE);
        let killed = process::kill_by_names(&procs);
        if killed > 0 {
            logs.push(format!("• 已关闭 {killed} 个相关运行进程"));
        }
    }

    logs.extend(web_a1::revert(&version_dir)?);
    logs.extend(web_a2::revert(&version_dir)?);
    logs.extend(wpf_a3::revert(&version_dir)?);
    let svc_out = services::revert_detailed(&version_dir, files_only)?;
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
            let _ = std::fs::remove_file(cfg_path);
        }
        let has_purged = svc_out.remaining.has_purged_history();
        let has_cont_conflicts = !cont_remaining.conflicts.is_empty();
        if !has_purged && !has_cont_conflicts {
            logs.push("★ 已完成全量还原（若之前使用 B2 永久删除过 Windows 服务，重启电脑后已从 .reg 重建的服务将恢复生效）。".into());
        } else {
            if has_purged {
                let purged_cnt = svc_out.remaining.purged_version_paths.len()
                    + svc_out.remaining.purged_old_versions.len();
                logs.push(format!(
                    "• 已还原其余全部可恢复项；但共有 {purged_cnt} 项历史文件/旧版本目录因曾执行「清空保险箱」已被永久删除，无法从本地恢复。"
                ));
            }
            if has_cont_conflicts {
                logs.push(format!(
                    "• 已还原其余可恢复项；但仍有 {} 项局域网互联服务存在外部修改冲突记录（已保留冲突记录，未覆盖外部配置）。",
                    cont_remaining.conflicts.len()
                ));
            }
        }
    } else {
        logs.push(format!(
            "• 已完成部分还原，尚有 {} 项服务与 {} 项互联修复记录保留在状态文件中（完整还原请勿启用 --files-only）。",
            svc_out.remaining.total_items(),
            usize::from(!cont_remaining.is_empty())
        ));
    }

    Ok(logs)
}

pub fn apply_continuity_only(override_dir: Option<&Path>, no_restart: bool) -> Result<Vec<String>> {
    let (version_dir, _) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;

    let micont = services::detect_micont_health();
    if matches!(
        micont,
        MicontHealth::Missing
            | MicontHealth::MarkedForDelete { .. }
            | MicontHealth::PendingReboot { .. }
            | MicontHealth::Unknown(_)
    ) {
        bail!(
            "无法直接启用局域网互联自愈：检测到 micont_service 状态异常（{}）。请先点击 GUI「一键修复互联服务」或运行 BetterMiPC_CLI repair-micont。",
            micont.summary_text()
        );
    }

    let mut logs = vec![format!("▶ 目标版本目录: {}", version_dir.display())];
    logs.extend(continuity::apply(&version_dir, true, false, !no_restart)?);
    sync_applied_continuity_flag(&version_dir, true)?;
    Ok(logs)
}

pub fn revert_continuity_only(override_dir: Option<&Path>, no_restart: bool) -> Result<Vec<String>> {
    let (version_dir, _) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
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

pub fn purge_vault(override_dir: Option<&Path>) -> Result<Vec<String>> {
    let (version_dir, _) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;
    services::purge_vault(&version_dir)
}

/// 一键修复/优化核心互联服务 `micont_service`（XiaoMi Continuity Service）。
pub fn repair_micont_service(override_dir: Option<&Path>, no_kill: bool) -> Result<Vec<String>> {
    let (version_dir, _) = process::resolve_version_dir(override_dir)?;
    let _op_lock = backup::OperationLock::acquire(&version_dir)?;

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
        let killed = process::kill_by_names(&["XiaomiPCManager", "MiSmartShareHost"]);
        if killed > 0 {
            logs.push(format!(
                "• 已关闭 {killed} 个管家/互联宿主进程以释放待删服务 SCM 句柄"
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
