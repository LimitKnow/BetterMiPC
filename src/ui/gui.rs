#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use bettermipc::config::{
    BackgroundOptConfig, ServiceConfig, ServiceMode, SlimmerConfig, UiAction, UiConfig,
};
use bettermipc::patches::services::{PartialVaultRecoveryPlan, PurgePlan};
use bettermipc::{elevate, ops};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

slint::include_modules!();
#[path = "window_chrome.rs"]
mod window_chrome;
#[path = "upgrade.rs"]
mod wizard;

fn read_config_from_ui(win: &AppWindow) -> SlimmerConfig {
    let files_only = win.get_files_only();
    let osd_mode = ServiceMode::from_index(win.get_svc_osd());
    SlimmerConfig {
        ui: UiConfig {
            top_app_store: UiAction::from_index(win.get_ui_top_app_store()),
            top_migrate: UiAction::from_index(win.get_ui_top_migrate()),
            nav_feedback: UiAction::from_index(win.get_ui_nav_feedback()),
            home_banner: UiAction::from_index(win.get_ui_home_banner()),
            home_cleaner: UiAction::from_index(win.get_ui_home_cleaner()),
            home_boot_boost: UiAction::from_index(win.get_ui_home_boot_boost()),
            home_driver: UiAction::from_index(win.get_ui_home_driver()),
            home_perf_mode: UiAction::from_index(win.get_ui_home_perf_mode()),
            home_battery: UiAction::from_index(win.get_ui_home_battery()),
            cc_perf_mode: UiAction::from_index(win.get_ui_cc_perf_mode()),
            tool_display: UiAction::from_index(win.get_ui_tool_display()),
            tool_cleaner: UiAction::from_index(win.get_ui_tool_cleaner()),
            tool_boot_boost: UiAction::from_index(win.get_ui_tool_boot_boost()),
        },
        services: ServiceConfig {
            cleaner_boost: ServiceMode::from_index(win.get_svc_cleaner_boost()),
            net_protect: ServiceMode::from_index(win.get_svc_net_protect()),
            app_store_bundle: ServiceMode::from_index(win.get_svc_app_store()),
            aux_plugins_task: ServiceMode::from_index(win.get_svc_aux_plugins()),
            audio_cast: ServiceMode::from_index(win.get_svc_audio_cast()),
            camera_stream: ServiceMode::from_index(win.get_svc_camera_stream()),
            dist_handoff: ServiceMode::from_index(win.get_svc_dist_handoff()),
            osd: osd_mode,
            anti_resurrect: ServiceMode::from_index(win.get_svc_anti_resurrect()),
            disk_cleanup: ServiceMode::from_index(win.get_svc_disk_cleanup()),
        },
        background_opt: BackgroundOptConfig {
            disable_pchost: win.get_opt_host_off(),
            disable_gesture: win.get_opt_gesture_off(),
            disable_remote_desk: !files_only && win.get_opt_remote_off(),
            disable_ai_service: !files_only && win.get_opt_ai_off(),
            osd_quiet: !files_only && win.get_opt_osd_quiet() && osd_mode == ServiceMode::Keep,
        },
        lan_continuity_fix: !files_only && win.get_opt_lan_continuity_fix(),
        files_only,
    }
}

fn write_config_to_ui(win: &AppWindow, cfg: &SlimmerConfig) {
    let files_only = win.get_files_only();
    win.set_choices_loaded(false);
    win.set_choices_guard_warning(false);
    win.set_ui_top_app_store(cfg.ui.top_app_store.to_index());
    win.set_ui_top_migrate(cfg.ui.top_migrate.to_index());
    win.set_ui_nav_feedback(cfg.ui.nav_feedback.to_index());
    win.set_ui_home_banner(cfg.ui.home_banner.to_index());
    win.set_ui_home_cleaner(cfg.ui.home_cleaner.to_index());
    win.set_ui_home_boot_boost(cfg.ui.home_boot_boost.to_index());
    win.set_ui_home_driver(cfg.ui.home_driver.to_index());
    win.set_ui_home_perf_mode(cfg.ui.home_perf_mode.to_index());
    win.set_ui_home_battery(cfg.ui.home_battery.to_index());
    win.set_ui_cc_perf_mode(cfg.ui.cc_perf_mode.to_index());
    win.set_ui_tool_display(cfg.ui.tool_display.to_index());
    win.set_ui_tool_cleaner(cfg.ui.tool_cleaner.to_index());
    win.set_ui_tool_boot_boost(cfg.ui.tool_boot_boost.to_index());

    win.set_svc_cleaner_boost(cfg.services.cleaner_boost.to_index());
    win.set_svc_net_protect(cfg.services.net_protect.to_index());
    win.set_svc_app_store(cfg.services.app_store_bundle.to_index());
    win.set_svc_aux_plugins(cfg.services.aux_plugins_task.to_index());
    win.set_svc_audio_cast(cfg.services.audio_cast.to_index());
    win.set_svc_camera_stream(cfg.services.camera_stream.to_index());
    win.set_svc_dist_handoff(cfg.services.dist_handoff.to_index());
    win.set_svc_osd(cfg.services.osd.to_index());
    win.set_svc_anti_resurrect(cfg.services.anti_resurrect.to_index());
    win.set_svc_disk_cleanup(cfg.services.disk_cleanup.to_index());

    win.set_opt_host_off(cfg.background_opt.disable_pchost);
    win.set_opt_gesture_off(cfg.background_opt.disable_gesture);
    win.set_opt_remote_off(!files_only && cfg.background_opt.disable_remote_desk);
    win.set_opt_ai_off(!files_only && cfg.background_opt.disable_ai_service);
    win.set_opt_osd_quiet(
        !files_only && cfg.background_opt.osd_quiet && cfg.services.osd == ServiceMode::Keep,
    );
    // 重置静默撤销记忆为 0（普通保留），确保从已应用静默切回普通保留绝不自动切到 B2 移除 OSD。
    win.invoke_reset_osd_quiet_undo();
    // 执行范围由目标目录决定，预设只改变选项。
    win.set_opt_lan_continuity_fix(!files_only && cfg.lan_continuity_fix);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Refresh {
    Select,
    Status,
    Applied,
}

fn load_target_options(
    win: &AppWindow,
    offline: bool,
    saved: Option<&SlimmerConfig>,
    reason: Refresh,
) {
    // 同一目录的状态刷新不能扩大执行范围，只有重新选择目录才重新确定模式。
    let files_only = offline
        || saved.is_some_and(|cfg| cfg.files_only)
        || (reason != Refresh::Select && win.get_files_only());
    win.set_files_only(files_only);
    if reason != Refresh::Status {
        write_config_to_ui(win, saved.unwrap_or(&SlimmerConfig::default()));
    } else if files_only {
        win.set_opt_lan_continuity_fix(false);
        win.set_opt_remote_off(false);
        win.set_opt_ai_off(false);
        win.set_opt_osd_quiet(false);
        win.invoke_reset_osd_quiet_undo();
    }
}

fn partial_recovery_guidance_text(version_dir: &std::path::Path) -> String {
    format!(
        "检测到旧版中断遗留的 Plugins\\data 半移入状态，已优先切至「日志与保险箱」页。\n目标目录: {}\n\n操作指引：\n1. 点击下方「预览修复」只读核对缺失静态文件补回清单、现用 rubbish.db 逐字节一致性及运行中进程指引；\n2. 核对无误后，按钮将切换为「确认修复」，再次点击仅执行本次 Plugins\\data 无损修复（绝不覆盖现用 rubbish.db，绝不触发常规全量还原或清空保险箱）；\n3. 修复完成后再按需执行常规应用或完整还原。",
        version_dir.display()
    )
}

fn apply_install_status(
    win: &AppWindow,
    custom_dir: &Option<PathBuf>,
    st: ops::InstallStatus,
    reason: Refresh,
) -> PathBuf {
    let reason = if !win.get_target_ready() || custom_dir.as_ref() != Some(&st.version_dir) {
        Refresh::Select
    } else {
        reason
    };
    load_target_options(win, st.files_only, st.applied_config.as_ref(), reason);
    win.set_upgrade_required(st.upgrade_required);
    win.set_partial_recovery_available(!st.upgrade_required && st.partial_recovery_available);
    if st.upgrade_required || !st.partial_recovery_available {
        win.set_partial_recovery_ready(false);
    }
    win.set_osd_quiet_supported(
        !win.get_files_only()
            && !st.upgrade_required
            && !st.partial_recovery_available
            && st.osd_quiet_supported,
    );
    win.set_osd_quiet_hint(st.osd_quiet_hint.into());
    if reason == Refresh::Select {
        win.set_runtime_report("".into());
    }
    win.set_target_ready(true);
    win.set_target_dir(st.version_dir.to_string_lossy().to_string().into());
    win.set_vault_warning(st.vault_warning.unwrap_or_default().into());
    if st.upgrade_required {
        write_config_to_ui(win, &SlimmerConfig::all_keep());
        win.set_active_tab(3);
        win.set_log_text("已暂停应用、还原与清空，请先使用升级助手。".into());
    } else if st.partial_recovery_available && reason == Refresh::Select {
        win.set_active_tab(2);
        win.set_log_text(partial_recovery_guidance_text(&st.version_dir).into());
    } else if st.isolated_vault
        && st.applied_config.is_none()
        && reason == Refresh::Select
        && !ops::upgrade::has_applied_once(&st.version_dir)
        && ops::upgrade::has_available_profiles(&st.version_dir, st.files_only)
    {
        write_config_to_ui(win, &SlimmerConfig::all_keep());
        win.set_active_tab(3);
        win.set_log_text("新版保险箱尚无已应用配置。请检查升级快照或手动选择精简项。".into());
    } else if reason == Refresh::Select {
        let source = if st.applied_config.is_some() {
            "已载入此目录的配置"
        } else if !win.get_files_only()
            && st.b1_b2_active
            && (st.a1_active || st.a2_active || st.a3_active)
            && !st.continuity_active
        {
            win.set_active_tab(2);
            "检测到文件补丁和后台精简记录，未找到完整配置。界面显示默认预设。\n若上次仅互联自愈未完成，请到「2. 后台服务与互联」点击「启用双层自愈」，无需再次点击「应用到本机」"
        } else {
            "已载入默认预设"
        };
        win.set_log_text(format!("{source}。目标目录为 {}", st.version_dir.display()).into());
    }
    let mut tags = Vec::new();
    if st.a1_active {
        tags.push("A1");
    }
    if st.a2_active {
        tags.push("A2");
    }
    if st.a3_active {
        tags.push("A3");
    }
    if st.b1_b2_active {
        tags.push("B1/B2");
    }
    if st.background_opt_active {
        tags.push("后台优化");
    }
    if st.continuity_active {
        tags.push("互联修复");
    }
    let badge = if st.upgrade_required {
        format!("v{} · 等待升级检查", st.version_name)
    } else if tags.is_empty() {
        format!("v{} · 未检测到补丁", st.version_name)
    } else {
        format!("v{} · 已启用 {}", st.version_name, tags.join("+"))
    };
    win.set_status_badge(badge.into());
    win.set_micont_status_text(st.micont_health.summary_text().into());
    win.set_micont_broken(!win.get_files_only() && st.micont_health.is_broken());
    win.set_micont_optimal(st.micont_health.is_optimal());
    win.set_continuity_status(st.continuity_summary.into());
    win.set_continuity_warning(st.continuity_race_detected);
    win.set_vaulted_items_count(st.vaulted_items as i32);
    if !st.files_only && !st.upgrade_required && !st.resident_processes.is_empty() {
        win.set_resident_warning(
            format!(
                "⚠ 检测到目标目录仍有后台/托盘/插件宿主进程运行（{}）：直接执行精简可能触发文件占用或 B2 服务待删锁定（DeleteFlag=1），建议先从系统托盘彻底退出小米电脑管家。",
                st.resident_processes.join("、")
            )
            .into(),
        );
    } else {
        win.set_resident_warning("".into());
    }
    st.version_dir
}

fn refresh(win: &AppWindow, custom_dir: &Option<PathBuf>, reason: Refresh) -> Option<PathBuf> {
    wizard::reset(win);
    match ops::detect_status(custom_dir.as_deref()) {
        Ok(st) => Some(apply_install_status(win, custom_dir, st, reason)),
        Err(e) => {
            win.set_upgrade_required(false);
            win.set_partial_recovery_available(false);
            win.set_partial_recovery_ready(false);
            win.set_osd_quiet_supported(false);
            win.set_osd_quiet_hint("未检测到有效安装目录，OSD 静默等待不可用。".into());
            win.set_runtime_report("".into());
            win.set_target_ready(false);
            win.set_files_only(true);
            write_config_to_ui(win, &SlimmerConfig::all_keep());
            win.set_vault_warning("".into());
            win.set_resident_warning("".into());
            if reason == Refresh::Select {
                win.set_log_text(format!("✖ 无法选择此目录：\n{e:#}").into());
            }
            win.set_target_dir(format!("未检测到安装目录 ({e})").into());
            win.set_status_badge("未检测到目录".into());
            win.set_continuity_status("未检测到安装目录".into());
            win.set_continuity_warning(false);
            win.set_vaulted_items_count(0);
            win.set_micont_status_text("未检测".into());
            win.set_micont_broken(false);
            win.set_micont_optimal(false);
            custom_dir.clone()
        }
    }
}

type PendingApply = std::sync::Mutex<Option<(Option<PathBuf>, SlimmerConfig, Vec<String>)>>;
type PendingPartialRecovery = std::sync::Mutex<Option<PartialVaultRecoveryPlan>>;

fn clear_pending_purge(win: &AppWindow, purge_ref: &std::sync::Mutex<Option<PurgePlan>>) {
    *purge_ref.lock().unwrap() = None;
    win.set_confirm_purge_open(false);
    win.set_purge_preview("".into());
}

fn clear_pending_resident(win: &AppWindow, pending_ref: &PendingApply) {
    *pending_ref.lock().unwrap() = None;
    win.set_confirm_resident_open(false);
    win.set_resident_prompt("".into());
}

fn clear_pending_partial_recovery(win: &AppWindow, recovery_ref: &PendingPartialRecovery) {
    *recovery_ref.lock().unwrap() = None;
    win.set_partial_recovery_ready(false);
}

fn can_modify(win: &AppWindow) -> bool {
    win.get_target_ready()
        && !win.get_busy()
        && !win.get_confirm_purge_open()
        && !win.get_confirm_resident_open()
        && !win.get_upgrade_required()
        && !win.get_partial_recovery_ready()
}

fn can_run_runtime_action(win: &AppWindow) -> bool {
    can_modify(win) && !win.get_files_only() && !win.get_partial_recovery_available()
}

fn apply_preset_preserving_independent_services(win: &AppWindow, mut cfg: SlimmerConfig) -> String {
    let files_only = win.get_files_only();
    let kept_remote = !files_only && win.get_opt_remote_off();
    let kept_ai = !files_only && win.get_opt_ai_off();
    cfg.background_opt.disable_remote_desk = kept_remote;
    cfg.background_opt.disable_ai_service = kept_ai;
    write_config_to_ui(win, &cfg);
    if kept_remote || kept_ai {
        let mut kept = Vec::new();
        if kept_remote {
            kept.push("远程桌面服务");
        }
        if kept_ai {
            kept.push("小米 AI 服务");
        }
        format!(
            "（已保留你原先在「后台优化」选择的 {} 停用状态，普通预设不会悄悄重置；如需恢复请在「后台优化」关闭或执行还原）",
            kept.join("、")
        )
    } else {
        "（独立远程桌面与小米 AI 服务保持原样，未悄悄改动）".to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreviewResolution {
    ArmedForConfirm,
    CancelledNoRevert,
    ProceedToNormalRevert,
}

fn apply_preview_recovery_outcome(
    win: &AppWindow,
    recovery_ref: &PendingPartialRecovery,
    dir: &Option<PathBuf>,
    files_only: bool,
    was_preview_click: bool,
    preview_result: anyhow::Result<Option<PartialVaultRecoveryPlan>>,
) -> PreviewResolution {
    match preview_result {
        Ok(Some(plan)) => {
            win.set_busy(false);
            let target_matches = win.get_target_dir().as_str()
                == plan.version_dir.to_string_lossy()
                && win.get_files_only() == files_only
                && (dir.is_none() || dir.as_ref() == Some(&plan.version_dir));
            if target_matches {
                let preview = format!(
                    "{}\n\n⚠ 【显式二次确认】点击下方「确认修复」将仅执行上述 Plugins\\data 无损修复，绝不覆盖现用 rubbish.db，绝不触发常规全量还原或清空保险箱，其余 {} 项已登记备份原封不动。\n如需取消，请点击「刷新状态」或切换目录。",
                    plan.summary(),
                    plan.registered_vault_count
                );
                *recovery_ref.lock().unwrap() = Some(plan);
                win.set_partial_recovery_available(true);
                win.set_partial_recovery_ready(true);
                win.set_active_tab(2);
                win.set_log_text(preview.into());
                PreviewResolution::ArmedForConfirm
            } else {
                clear_pending_partial_recovery(win, recovery_ref);
                let _ = refresh(win, dir, Refresh::Status);
                win.set_active_tab(2);
                win.set_log_text(
                    "✖ 目标目录或模式在「预览修复」期间发生变化，已取消预览并刷新状态（未执行常规还原）。如需修复请重新点击「预览修复」。"
                        .into(),
                );
                PreviewResolution::CancelledNoRevert
            }
        }
        Err(err) => {
            clear_pending_partial_recovery(win, recovery_ref);
            win.set_busy(false);
            let _ = refresh(win, dir, Refresh::Status);
            win.set_active_tab(2);
            win.set_log_text(
                format!(
                    "✖ 检测到 Plugins\\data 半移入异常但未通过严格校验，已取消本次修复并保留全部文件（未执行常规还原）：\n{err:#}"
                )
                .into(),
            );
            PreviewResolution::CancelledNoRevert
        }
        Ok(None) => {
            if was_preview_click {
                // 点击「预览修复」后若计划已消失或失效，必须取消、刷新并提示，绝不允许回落为常规全量还原。
                clear_pending_partial_recovery(win, recovery_ref);
                win.set_partial_recovery_available(false);
                win.set_busy(false);
                let _ = refresh(win, dir, Refresh::Status);
                win.set_active_tab(2);
                win.set_log_text(
                    "✖ 待修复的 Plugins\\data 半移入计划已消失或失效，已取消本次「预览修复」并刷新状态（绝未执行常规全量还原，未修改任何文件）。请核对当前状态后再按需操作。"
                        .into(),
                );
                PreviewResolution::CancelledNoRevert
            } else {
                PreviewResolution::ProceedToNormalRevert
            }
        }
    }
}

fn can_trigger_revert_or_confirm_recovery(win: &AppWindow) -> bool {
    win.get_target_ready()
        && !win.get_busy()
        && !win.get_confirm_purge_open()
        && !win.get_confirm_resident_open()
        && !win.get_upgrade_required()
}

fn spawn_apply(
    win: &AppWindow,
    dir: Option<PathBuf>,
    cfg: SlimmerConfig,
    kill_resident: bool,
    confirmed_resident: Option<Vec<String>>,
) {
    win.set_busy(true);
    win.set_active_tab(2);
    win.set_log_text(
        if cfg.files_only {
            "正在应用离线文件修改..."
        } else if kill_resident {
            "正在按确认清单结束目标目录驻留进程并应用所选配置..."
        } else {
            "正在应用所选配置..."
        }
        .into(),
    );

    let w_done = win.as_weak();
    std::thread::spawn(move || {
        let res = ops::apply_all_with_confirmed_resident(
            dir.as_deref(),
            &cfg,
            false,
            kill_resident,
            confirmed_resident.as_deref(),
            false,
        );
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(win) = w_done.upgrade() {
                let reason = if res.is_ok() {
                    Refresh::Applied
                } else {
                    Refresh::Status
                };
                match res {
                    Ok(lines) => win.set_log_text(lines.join("\n").into()),
                    Err(e) => win.set_log_text(format!("✖ 执行失败：\n{e:#}").into()),
                }
                win.set_busy(false);
                win.set_partial_recovery_ready(false);
                let _ = refresh(&win, &dir, reason);
            }
        });
    });
}

fn main() -> anyhow::Result<()> {
    if elevate::try_relaunch_elevated()? {
        return Ok(());
    }

    let win = AppWindow::new()?;
    window_chrome::bind(&win);
    let custom_dir = Rc::new(RefCell::new(refresh(&win, &None, Refresh::Select)));
    wizard::bind(&win, &custom_dir);
    let pending_purge = std::sync::Arc::new(std::sync::Mutex::new(None));
    let pending_apply: std::sync::Arc<PendingApply> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let pending_partial_recovery: std::sync::Arc<PendingPartialRecovery> =
        std::sync::Arc::new(std::sync::Mutex::new(None));

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge.clone();
        let apply_ref = pending_apply.clone();
        let recovery_ref = pending_partial_recovery.clone();
        win.on_pick_dir(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() || win.get_confirm_purge_open() || win.get_confirm_resident_open() {
                return;
            }
            if let Some(folder) = rfd::FileDialog::new()
                .set_title("选择小米电脑管家安装目录或版本目录（6.0.0.39 / 6.0.2.30 / 6.0.2.47）")
                .pick_folder()
            {
                clear_pending_purge(&win, purge_ref.as_ref());
                clear_pending_resident(&win, apply_ref.as_ref());
                clear_pending_partial_recovery(&win, recovery_ref.as_ref());
                *dir_ref.borrow_mut() = refresh(&win, &Some(folder), Refresh::Select);
            }
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let recovery_ref = pending_partial_recovery.clone();
        win.on_refresh_status(move || {
            if let Some(win) = w.upgrade()
                && !win.get_busy()
                && !win.get_confirm_purge_open()
                && !win.get_confirm_resident_open()
            {
                let was_armed = win.get_partial_recovery_ready();
                clear_pending_partial_recovery(&win, recovery_ref.as_ref());
                let target = refresh(&win, &dir_ref.borrow(), Refresh::Status);
                *dir_ref.borrow_mut() = target.clone();
                if was_armed {
                    win.set_active_tab(2);
                    win.set_log_text(
                        if win.get_partial_recovery_available() {
                            "已刷新状态并取消待确认的半移入修复预览，未修改任何文件或备份。如需修复请重新点击「预览修复」。"
                        } else {
                            "已刷新状态并取消待确认的半移入修复预览，未修改任何文件或备份。"
                        }
                        .into(),
                    );
                } else if win.get_partial_recovery_available()
                    && let Some(dir) = target.as_deref()
                {
                    win.set_active_tab(2);
                    win.set_log_text(partial_recovery_guidance_text(dir).into());
                }
            }
        });
    }

    {
        let w = win.as_weak();
        win.on_preset_recommended(move || {
            if let Some(win) = w.upgrade()
                && can_modify(&win)
            {
                let note = apply_preset_preserving_independent_services(
                    &win,
                    SlimmerConfig::recommended_remove(),
                );
                win.set_log_text(
                    format!(
                        "已切换为推荐预设，保留首页电池卡，B2 移除 OSD 和工具页 OSD 设置。{note}"
                    )
                    .into(),
                );
            }
        });
    }

    {
        let w = win.as_weak();
        win.on_preset_hide(move || {
            if let Some(win) = w.upgrade()
                && can_modify(&win)
            {
                let note = apply_preset_preserving_independent_services(
                    &win,
                    SlimmerConfig::conservative_hide(),
                );
                win.set_log_text(
                    format!(
                        "已切换为保守预设。OSD 默认使用 B2 移除，包括工具页 OSD 设置。如需保留，请在后台服务页修改。{note}"
                    )
                    .into(),
                );
            }
        });
    }

    {
        let w = win.as_weak();
        win.on_preset_keep(move || {
            if let Some(win) = w.upgrade()
                && can_modify(&win)
            {
                write_config_to_ui(&win, &SlimmerConfig::all_keep());
                win.set_log_text(
                    "已切换为「全部保留」预设（界面、后台服务与后台优化五项开关均设为保留；应用或还原后生效）。"
                        .into(),
                );
            }
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let apply_ref = pending_apply.clone();
        let recovery_ref = pending_partial_recovery.clone();
        win.on_apply_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_modify(&win) {
                return;
            }
            clear_pending_partial_recovery(&win, recovery_ref.as_ref());
            let cfg = read_config_from_ui(&win);
            let dir = dir_ref.borrow().clone();
            // 若当前保险箱预检已不通过（如旧版半移入未修复），直接进入 apply 报错，避免误导用户先结束进程再被预检拦截。
            if !cfg.files_only
                && ops::preflight_vault_ready(dir.as_deref(), cfg.files_only).is_ok()
                && let Ok(resident) = ops::detect_resident_processes(dir.as_deref(), &cfg)
                && !resident.is_empty()
            {
                let service_note = if cfg.services.has_b2_win_services() {
                    "本轮配置包含插件/文件修改及 Windows 服务 B2 永久移除，托盘、插件宿主（如 XiaomiPcHost.exe）或互联宿主仍持有句柄时易触发文件占用失败或服务待删锁定（DeleteFlag=1）。"
                } else {
                    "本轮配置涉及界面/插件/组件文件修改，目标目录内的托盘或插件宿主（如 XiaomiPcHost.exe）仍运行时易触发文件占用失败。"
                };
                *apply_ref.lock().unwrap() = Some((dir, cfg, resident.clone()));
                win.set_resident_prompt(
                    format!(
                        "检测到目标目录当前仍有与本轮操作相关的驻留进程在运行：\n{}\n\n{service_note}\n\n说明：点击「结束所列进程并继续」时，仅会结束上方明确列出的目标目录进程并复检退出，绝不触碰目录外进程或核心受保护进程（XiaomiHost.exe / XiaomiClipboard.exe / MiScreenShare.exe 等）；若确认后出现未列出的新进程名将安全停止并要求重新确认。\n\n建议操作：\n1. 点击「取消（先从托盘退出）」并从任务栏右下角托盘彻底退出小米电脑管家后重试；\n2. 或点击「结束所列进程并继续」由 BetterMiPC 按上方清单结束进程后继续应用。",
                        resident.join("\n")
                    )
                    .into(),
                );
                win.set_confirm_resident_open(true);
                win.set_active_tab(2);
                return;
            }
            spawn_apply(&win, dir, cfg, false, None);
        });
    }

    {
        let w = win.as_weak();
        let apply_ref = pending_apply.clone();
        win.on_cancel_resident_apply(move || {
            if let Some(win) = w.upgrade() {
                clear_pending_resident(&win, apply_ref.as_ref());
                win.set_log_text(
                    "已取消应用，未修改任何文件或系统服务。请从系统托盘彻底退出小米电脑管家后再点击「应用到本机」。"
                        .into(),
                );
            } else {
                *apply_ref.lock().unwrap() = None;
            }
        });
    }

    {
        let w = win.as_weak();
        let apply_ref = pending_apply.clone();
        let confirm_exec = move |kill_resident: bool| {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() || !win.get_confirm_resident_open() || !win.get_target_ready() {
                return;
            }
            let pending = apply_ref.lock().unwrap().take();
            win.set_confirm_resident_open(false);
            win.set_resident_prompt("".into());
            let Some((dir, cfg, confirmed_names)) = pending else {
                win.set_log_text("✖ 待确认应用上下文已失效，请重新点击「应用到本机」。".into());
                return;
            };
            let allowlist = kill_resident.then_some(confirmed_names);
            spawn_apply(&win, dir, cfg, kill_resident, allowlist);
        };
        let keep_exec = confirm_exec.clone();
        win.on_apply_keep_resident(move || keep_exec(false));
        win.on_apply_kill_resident(move || confirm_exec(true));
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let recovery_ref = pending_partial_recovery.clone();
        win.on_revert_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_trigger_revert_or_confirm_recovery(&win) {
                return;
            }
            let dir = dir_ref.borrow().clone();
            let files_only = win.get_files_only();

            // 二次点击「确认修复」：严格仅执行已核验的 Plugins\data 半移入无损修复，绝不回落触发常规全量还原或清空。
            if win.get_partial_recovery_ready() {
                let armed = recovery_ref.lock().unwrap().take();
                win.set_partial_recovery_ready(false);
                let Some(plan) = armed.filter(|p| {
                    Some(&p.version_dir) == dir.as_ref() && p.files_only == files_only
                }) else {
                    let _ = refresh(&win, &dir, Refresh::Status);
                    win.set_active_tab(2);
                    win.set_log_text(
                        "✖ 待确认的半移入修复预览已失效（目标目录或模式已变化），已取消修复并刷新状态，绝未执行常规还原。如需修复请重新点击「预览修复」。"
                            .into(),
                    );
                    return;
                };
                win.set_busy(true);
                win.set_active_tab(2);
                win.set_log_text(
                    "正在重核目标进程、目标路径、备份来源、来源状态与修复计划并执行 Plugins\\data 无损修复..."
                        .into(),
                );
                let w_done = win.as_weak();
                let rec_done = recovery_ref.clone();
                std::thread::spawn(move || {
                    let res = ops::confirm_partial_vault_recovery(&plan, files_only);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = w_done.upgrade() {
                            clear_pending_partial_recovery(&win, rec_done.as_ref());
                            win.set_busy(false);
                            let _ = refresh(&win, &dir, Refresh::Status);
                            win.set_active_tab(2);
                            match res {
                                Ok(lines) => win.set_log_text(lines.join("\n").into()),
                                Err(e) => win.set_log_text(
                                    format!(
                                        "✖ Plugins\\data 无损修复未执行（已保留全部现用文件与备份，未触发常规还原）：\n{e:#}"
                                    )
                                    .into(),
                                ),
                            }
                        }
                    });
                });
                return;
            }

            // 按钮为「预览修复」时仅执行只读预览，若计划消失或失效必须取消、刷新并提示，绝不回落为常规全量还原；
            // 按钮为常规「还原修改」时亦先只读检查半移入，仅在确认无半移入时才执行常规还原。
            let was_preview_click = win.get_partial_recovery_available();
            clear_pending_partial_recovery(&win, recovery_ref.as_ref());
            win.set_busy(true);
            win.set_active_tab(2);
            win.set_log_text(
                if was_preview_click {
                    "正在只读核对 Plugins\\data 半移入状态并生成修复预览..."
                } else if files_only {
                    "正在核对离线备份并还原文件..."
                } else {
                    "正在核对保险箱与恢复状态..."
                }
                .into(),
            );

            let w_done = win.as_weak();
            let rec_done = recovery_ref.clone();
            std::thread::spawn(move || {
                let preview = ops::preview_partial_vault_recovery(dir.as_deref(), files_only);
                if matches!(preview, Ok(None)) && !was_preview_click {
                    let res = ops::revert_all(dir.as_deref(), files_only, false);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = w_done.upgrade() {
                            clear_pending_partial_recovery(&win, rec_done.as_ref());
                            win.set_busy(false);
                            let _ = refresh(&win, &dir, Refresh::Status);
                            match res {
                                Ok(lines) => win.set_log_text(lines.join("\n").into()),
                                Err(e) => win.set_log_text(format!("✖ 还原失败：\n{e:#}").into()),
                            }
                        }
                    });
                    return;
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        let _ = apply_preview_recovery_outcome(
                            &win,
                            rec_done.as_ref(),
                            &dir,
                            files_only,
                            was_preview_click,
                            preview,
                        );
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        win.on_repair_micont_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_modify(&win) || win.get_files_only() {
                return;
            }
            let dir = dir_ref.borrow().clone();
            win.set_busy(true);
            win.set_active_tab(2);
            win.set_log_text("正在检测并修复核心互联服务 micont_service...".into());

            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::repair_micont_service(dir.as_deref(), false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        match res {
                            Ok(lines) => win.set_log_text(lines.join("\n").into()),
                            Err(e) => {
                                win.set_log_text(format!("✖ 修复互联服务失败：\n{e:#}").into())
                            }
                        }
                        win.set_busy(false);
                        let _ = refresh(&win, &dir, Refresh::Status);
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        win.on_continuity_apply_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_modify(&win) || win.get_files_only() {
                return;
            }
            let dir = dir_ref.borrow().clone();
            win.set_busy(true);
            win.set_active_tab(2);
            win.set_log_text("正在应用双层局域网互联自愈修复...".into());

            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::apply_continuity_only(dir.as_deref(), false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        match res {
                            Ok(lines) => {
                                win.set_log_text(lines.join("\n").into());
                                win.set_opt_lan_continuity_fix(true);
                            }
                            Err(e) => {
                                win.set_log_text(format!("✖ 启用双层互联自愈失败：\n{e:#}").into())
                            }
                        }
                        win.set_busy(false);
                        let _ = refresh(&win, &dir, Refresh::Status);
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        win.on_continuity_revert_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_modify(&win) || win.get_files_only() {
                return;
            }
            let dir = dir_ref.borrow().clone();
            win.set_busy(true);
            win.set_active_tab(2);
            win.set_log_text("正在撤销双层局域网互联自愈修复...".into());

            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::revert_continuity_only(dir.as_deref(), false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        match res {
                            Ok(lines) => {
                                win.set_log_text(lines.join("\n").into());
                                win.set_opt_lan_continuity_fix(false);
                            }
                            Err(e) => {
                                win.set_log_text(format!("✖ 撤销双层互联自愈失败：\n{e:#}").into())
                            }
                        }
                        win.set_busy(false);
                        let _ = refresh(&win, &dir, Refresh::Status);
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge.clone();
        win.on_purge_vault_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_modify(&win) {
                return;
            }
            let Some(dir) = dir_ref.borrow().clone() else {
                return;
            };
            win.set_busy(true);
            win.set_log_text("正在核对保险箱来源和清单...".into());
            let w_done = win.as_weak();
            let purge_ref = purge_ref.clone();
            std::thread::spawn(move || {
                let result = ops::preview_purge(Some(&dir));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        win.set_busy(false);
                        win.set_active_tab(2);
                        match result {
                            Ok(plan) if plan.is_empty() => {
                                win.set_log_text("没有需要清空的文件备份。".into())
                            }
                            Ok(plan) if plan.version_dir == dir => {
                                win.set_purge_preview(plan.summary().into());
                                *purge_ref.lock().unwrap() = Some(plan);
                                win.set_confirm_purge_open(true);
                            }
                            Ok(_) => win.set_log_text("✖ 目标路径已变化，请重新选择目录。".into()),
                            Err(e) => {
                                win.set_log_text(format!("✖ 无法预览清空清单：\n{e:#}").into())
                            }
                        }
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let purge_ref = pending_purge.clone();
        win.on_cancel_purge_vault(move || {
            if let Some(win) = w.upgrade() {
                clear_pending_purge(&win, purge_ref.as_ref());
                win.set_log_text("已取消清空，未删除备份。".into());
            } else {
                *purge_ref.lock().unwrap() = None;
            }
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge.clone();
        win.on_confirm_purge_vault(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() || !win.get_confirm_purge_open() || !win.get_target_ready() {
                return;
            }
            let confirmed = purge_ref.lock().unwrap().take();
            win.set_confirm_purge_open(false);
            win.set_purge_preview("".into());
            let current_dir = dir_ref.borrow().clone();
            let Some(plan) =
                confirmed.filter(|plan| Some(&plan.version_dir) == current_dir.as_ref())
            else {
                win.set_log_text("✖ 未锁定清单或目标已变更，请重新预览。".into());
                return;
            };
            win.set_busy(true);
            win.set_log_text("正在复核并清空已确认的备份...".into());
            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::confirm_purge(&plan);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        match res {
                            Ok(lines) => win.set_log_text(lines.join("\n").into()),
                            Err(e) => win.set_log_text(format!("✖ 清空保险箱失败：\n{e:#}").into()),
                        }
                        win.set_busy(false);
                        let _ = refresh(&win, &current_dir, Refresh::Status);
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        win.on_inspect_runtime(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_run_runtime_action(&win) {
                return;
            }
            let dir = dir_ref.borrow().clone();
            let target_str = win.get_target_dir().to_string();
            win.set_busy(true);
            win.set_runtime_report("正在只读扫描本机进程、核心服务与 OSD 监控日志...".into());
            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::inspect_runtime(dir.as_deref(), false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        win.set_busy(false);
                        if win.get_target_dir().as_str() == target_str && !win.get_files_only() {
                            match res {
                                Ok(report) => win.set_runtime_report(report.into()),
                                Err(e) => win.set_runtime_report(
                                    format!("✖ 运行状态复查未执行：\n{e:#}").into(),
                                ),
                            }
                        }
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        win.on_trim_webview(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_run_runtime_action(&win) {
                return;
            }
            let dir = dir_ref.borrow().clone();
            let target_str = win.get_target_dir().to_string();
            win.set_busy(true);
            win.set_runtime_report(
                "正在对已隐藏的管家 WebView2 子进程执行一次性工作集回收（绝不结束进程）...".into(),
            );
            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::trim_webview_runtime(dir.as_deref(), false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        win.set_busy(false);
                        if win.get_target_dir().as_str() == target_str && !win.get_files_only() {
                            match res {
                                Ok(report) => win.set_runtime_report(report.into()),
                                Err(e) => win.set_runtime_report(
                                    format!("✖ WebView2 工作集回收未执行：\n{e:#}").into(),
                                ),
                            }
                        }
                    }
                });
            });
        });
    }

    win.run()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{self, Platform, PlatformError, WindowAdapter};

    struct Headless;

    impl Platform for Headless {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
        }
    }

    #[test]
    fn offline_scope_and_upgrade_controls_survive_refresh_without_live_changes() {
        platform::set_platform(Box::new(Headless)).unwrap();
        let win = AppWindow::new().unwrap();
        let mut saved = SlimmerConfig::all_keep();
        saved.files_only = true;
        load_target_options(&win, false, Some(&saved), Refresh::Select);
        assert_eq!(read_config_from_ui(&win), saved);

        for cfg in [
            SlimmerConfig::recommended_remove(),
            SlimmerConfig::conservative_hide(),
            SlimmerConfig::all_keep(),
        ] {
            write_config_to_ui(&win, &cfg);
            load_target_options(&win, false, None, Refresh::Status);
            let read = read_config_from_ui(&win);
            assert!(read.files_only);
            assert!(!read.lan_continuity_fix);
            assert_eq!(read.ui, cfg.ui);
            assert_eq!(read.services, cfg.services);
        }

        load_target_options(&win, false, None, Refresh::Select);
        assert_eq!(read_config_from_ui(&win), SlimmerConfig::default());
        assert_eq!(win.get_svc_osd(), 2);
        load_target_options(&win, true, Some(&SlimmerConfig::default()), Refresh::Select);
        assert!(read_config_from_ui(&win).files_only);
        assert!(!read_config_from_ui(&win).lan_continuity_fix);

        check_wizard(&win);
    }

    fn check_wizard(win: &AppWindow) {
        win.set_target_ready(true);
        win.set_active_tab(3);
        win.set_target_dir(r"D:\小米电脑管家副本\6.0.2.30".into());
        win.set_status_badge("v6.0.2.30 · 等待升级检查".into());
        win.window().set_size(slint::PhysicalSize::new(740, 620));
        win.show().unwrap();
        win.set_upgrade_required(true);
        assert!(!can_modify(win));
        let review = ops::upgrade::Review {
            dir: "version".into(),
            files_only: true,
            notes: vec![
                r"当前保险箱 · D:\小米电脑管家副本\_bettermipc_vault".into(),
                "未查询系统服务、计划任务或进程拦截设置。".into(),
                "检测到覆盖升级 6.0.0.39 → 6.0.2.30，新版三份原件已核验。".into(),
                "原版本目录已消失，仅能保存现存保险箱，无法补回旧原件。".into(),
                "保留共享保险箱，启用新版独立目录。不导入旧服务、任务 XML 或文件。".into(),
                "后台记录 2 项，旧目录备份及辅助文件 0 项，有已保存的选择。".into(),
                format!(
                    r"快照数据 2.36 MiB · D:\小米电脑管家副本\_bettermipc_upgrades\6.0.0.39\{}",
                    "abc123ef".repeat(8)
                ),
            ],
            blockers: Vec::new(),
            action: Some(ops::upgrade::Action::Isolate),
            confirmation: "a".repeat(64),
            profiles: Vec::new(),
            has_guard_receipt: false,
        };
        wizard::show_review(win, review.clone(), "");
        assert_eq!(win.get_upgrade_action(), 3);
        assert!(!win.get_upgrade_token().is_empty());
        let confirmation = win.window().take_snapshot().unwrap();
        assert_eq!((confirmation.width(), confirmation.height()), (740, 620));

        // 覆盖 4 种 upgrade-action 状态及 Tab 1 跨版本锁提示渲染
        for (act, expected_code) in [
            (ops::upgrade::Action::Prepare, 1),
            (ops::upgrade::Action::SwitchVault, 2),
            (ops::upgrade::Action::CleanB1AndIsolate, 4),
        ] {
            let mut r = review.clone();
            r.action = Some(act);
            wizard::show_review(win, r, "");
            assert_eq!(win.get_upgrade_action(), expected_code);
            assert!(win.window().take_snapshot().is_ok());
        }
        win.set_active_tab(1);
        win.set_files_only(false);
        assert!(win.window().take_snapshot().is_ok());
        win.set_active_tab(3);
        win.set_files_only(true);

        let mut next = review;
        next.notes = vec!["新版三份原件已核验，可按新版文件重新生成补丁。".into()];
        next.action = None;
        next.confirmation.clear();
        next.profiles = vec![
            ops::upgrade::Profile {
                id: "b".repeat(64),
                source_version: "6.0.2.30".into(),
                before_install: true,
                created_at: "2026-12-19 22:00".into(),
                summary: "界面12项 · 后台10组".into(),
            },
            ops::upgrade::Profile {
                id: "c".repeat(64),
                source_version: "6.0.0.39".into(),
                before_install: false,
                created_at: String::new(),
                summary: String::new(),
            },
        ];
        win.set_upgrade_required(false);
        win.set_status_badge("v6.0.2.47 · 未检测到补丁".into());
        wizard::show_review(win, next, "");
        let selection = win.window().take_snapshot().unwrap();
        assert_ne!(confirmation.as_bytes(), selection.as_bytes());
        wizard::reset(win);
        assert!(win.get_upgrade_token().is_empty() && win.get_upgrade_action() == 0);
        assert!(can_modify(win));
        win.set_active_tab(0);
        win.set_files_only(false);
        win.set_choices_loaded(true);
        win.set_choices_guard_warning(true);
        win.set_opt_lan_continuity_fix(false);
        assert!(win.window().take_snapshot().is_ok());

        // 覆盖驻留进程确认横幅状态与锁定门禁
        win.set_resident_warning("⚠ 检测到驻留进程 XiaomiPCManager.exe".into());
        win.set_active_tab(1);
        assert!(win.window().take_snapshot().is_ok());
        win.set_confirm_resident_open(true);
        win.set_resident_prompt("检测到目标目录当前仍有驻留进程：XiaomiPCManager.exe".into());
        win.set_active_tab(2);
        assert!(!can_modify(win));
        assert!(win.window().take_snapshot().is_ok());
        win.set_confirm_resident_open(false);
        win.set_resident_prompt("".into());
        win.set_resident_warning("".into());
        assert!(can_modify(win));

        // 覆盖无框窗体绑定（无头安全）、960x720 与 740x620 双尺寸及半移入两步修复门禁
        window_chrome::bind(win);
        let root =
            std::env::temp_dir().join(format!("bettermipc_gui_partial_rec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ver_dir = root.join("6.0.2.47");
        std::fs::create_dir_all(ver_dir.join("dist")).unwrap();
        std::fs::write(
            ver_dir.join("dist/index.html"),
            b"<html><body>ok</body></html>",
        )
        .unwrap();
        let vault_dir = bettermipc::infra::backup::vault_root_for(&ver_dir);
        std::fs::create_dir_all(vault_dir.join("files")).unwrap();
        std::fs::write(vault_dir.join("files/XaAppStore.exe"), b"registered-b2").unwrap();
        let st_disk = bettermipc::patches::services::ServicePruneState {
            source_version: Some("6.0.2.47".into()),
            vaulted_version_paths: vec!["XaAppStore.exe".into()],
            ..Default::default()
        };
        std::fs::write(
            vault_dir.join("service_prune_state.json"),
            serde_json::to_vec_pretty(&st_disk).unwrap(),
        )
        .unwrap();

        let status_avail = ops::InstallStatus {
            files_only: true,
            upgrade_required: false,
            isolated_vault: false,
            partial_recovery_available: true,
            vault_warning: Some(
                "检测到旧版中断遗留的 Plugins\\data 半移入状态，请点击「预览修复」。".into(),
            ),
            version_dir: ver_dir.clone(),
            version_name: "6.0.2.47".into(),
            older_versions: Vec::new(),
            a1_active: true,
            a2_active: true,
            a3_active: true,
            b1_b2_active: true,
            background_opt_active: false,
            osd_quiet_supported: false,
            osd_quiet_hint: "离线副本模式不支持 OSD 静默等待。".into(),
            continuity_active: false,
            continuity_summary: "离线模式，未查询系统".into(),
            continuity_race_detected: false,
            vaulted_items: 1,
            micont_health: bettermipc::patches::services::MicontHealth::Unknown("离线模式".into()),
            resident_processes: Vec::new(),
            applied_config: None,
        };
        win.set_active_tab(0);
        let applied_dir = apply_install_status(win, &None, status_avail, Refresh::Select);
        assert_eq!(applied_dir, ver_dir);
        assert!(win.get_partial_recovery_available());
        assert!(!win.get_partial_recovery_ready());
        assert_eq!(
            win.get_active_tab(),
            2,
            "发现可修复半移入时应优先切至日志页"
        );
        let guidance = win.get_log_text().to_string();
        assert!(guidance.contains("预览修复") && guidance.contains("确认修复"));
        win.window().set_size(slint::PhysicalSize::new(960, 720));
        assert!(win.window().take_snapshot().is_ok());
        win.window().set_size(slint::PhysicalSize::new(740, 620));
        assert!(win.window().take_snapshot().is_ok());

        let recovery_ref = PendingPartialRecovery::new(None);
        let plan = PartialVaultRecoveryPlan {
            version_dir: ver_dir.clone(),
            vault: vault_dir.clone(),
            source_version: "6.0.2.47".into(),
            files_only: true,
            state_fingerprint: [0u8; 32],
            running_target_processes: Vec::new(),
            registered_vault_count: 1,
            entries: vec![bettermipc::patches::services::PartialRecoveryEntry {
                file_name: "bc40176faf25412aba25222375892f17".into(),
                action: bettermipc::patches::services::PartialRecoveryAction::RestoreMissingStatic,
                size: 0,
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            }],
            confirmation: "1234567890ABCDEF".into(),
        };
        assert_eq!(
            apply_preview_recovery_outcome(
                win,
                &recovery_ref,
                &Some(ver_dir.clone()),
                true,
                true,
                Ok(Some(plan)),
            ),
            PreviewResolution::ArmedForConfirm
        );
        assert!(win.get_partial_recovery_available());
        assert!(win.get_partial_recovery_ready());
        assert!(!can_modify(win), "确认修复预览态必须禁用应用/清空等操作");
        assert!(can_trigger_revert_or_confirm_recovery(win));
        assert!(win.window().take_snapshot().is_ok());

        // 模拟点击「预览修复」后计划已消失：必须取消、刷新并提示，绝不允许回落为常规全量还原
        assert_eq!(
            apply_preview_recovery_outcome(
                win,
                &recovery_ref,
                &Some(ver_dir.clone()),
                true,
                true,
                Ok(None),
            ),
            PreviewResolution::CancelledNoRevert
        );
        assert!(!win.get_partial_recovery_ready());
        assert!(!win.get_partial_recovery_available());
        assert_eq!(win.get_active_tab(), 2);
        let cancel_msg = win.get_log_text().to_string();
        assert!(cancel_msg.contains("预览修复") && cancel_msg.contains("绝未执行常规全量还原"));
        assert!(
            vault_dir.join("files/XaAppStore.exe").is_file(),
            "取消预览绝不可触发全量还原"
        );
        assert!(!ver_dir.join("XaAppStore.exe").exists());

        // 仅当按钮为常规还原（was_preview_click == false）且无半移入时才允许进入常规还原
        assert_eq!(
            apply_preview_recovery_outcome(
                win,
                &recovery_ref,
                &Some(ver_dir.clone()),
                true,
                false,
                Ok(None),
            ),
            PreviewResolution::ProceedToNormalRevert
        );

        // 覆盖第五页「后台优化」(active-tab = 4) 双尺寸渲染、独立服务预设保留、已应用静默撤销记忆清零及运行时门禁
        win.set_files_only(false);
        win.set_target_ready(true);
        win.set_upgrade_required(false);
        win.set_partial_recovery_available(false);
        win.set_partial_recovery_ready(false);
        win.set_osd_quiet_supported(true);
        win.set_osd_quiet_hint("测试提示：可用".into());
        win.set_active_tab(4);
        assert!(can_run_runtime_action(win));

        // 1) 普通预设（推荐/保守）绝不可悄悄重置已选的远程桌面与小米 AI 服务，且应取消 OSD 静默兼容
        win.set_opt_remote_off(true);
        win.set_opt_ai_off(true);
        win.set_svc_osd(0);
        win.set_opt_osd_quiet(true);
        let note_rec =
            apply_preset_preserving_independent_services(win, SlimmerConfig::recommended_remove());
        assert!(note_rec.contains("远程桌面服务") && note_rec.contains("小米 AI 服务"));
        assert!(win.get_opt_remote_off() && win.get_opt_ai_off());
        assert!(!win.get_opt_osd_quiet() && win.get_svc_osd() == 2);

        let note_hide =
            apply_preset_preserving_independent_services(win, SlimmerConfig::conservative_hide());
        assert!(note_hide.contains("远程桌面服务") && note_hide.contains("小米 AI 服务"));
        assert!(win.get_opt_remote_off() && win.get_opt_ai_off());

        // 2) 载入已应用的 OSD 静默配置（svc-osd=0, osd_quiet=true）后，read_config_from_ui 与撤销记忆重置正确
        let mut applied_quiet = SlimmerConfig::all_keep();
        applied_quiet.services.osd = ServiceMode::Keep;
        applied_quiet.background_opt.osd_quiet = true;
        applied_quiet.background_opt.disable_pchost = true;
        write_config_to_ui(win, &applied_quiet);
        let roundtrip = read_config_from_ui(win);
        assert!(roundtrip.background_opt.osd_quiet);
        assert!(roundtrip.background_opt.disable_pchost);
        assert_eq!(roundtrip.services.osd, ServiceMode::Keep);

        // 3) 运行时操作门禁：离线、升级锁、修复可用/就绪、busy 时均须禁用
        win.set_files_only(true);
        assert!(!can_run_runtime_action(win));
        win.set_files_only(false);
        win.set_partial_recovery_available(true);
        assert!(!can_run_runtime_action(win));
        win.set_partial_recovery_available(false);
        win.set_busy(true);
        assert!(!can_run_runtime_action(win));
        win.set_busy(false);
        assert!(can_run_runtime_action(win));

        // 4) 第五页在 960x720 与 740x620 双尺寸下无头渲染通过
        win.set_runtime_report("只读复查样例报告：4 个核心服务运行中。".into());
        win.window().set_size(slint::PhysicalSize::new(960, 720));
        assert!(win.window().take_snapshot().is_ok());
        win.window().set_size(slint::PhysicalSize::new(740, 620));
        assert!(win.window().take_snapshot().is_ok());

        let _ = std::fs::remove_dir_all(&root);

        win.hide().unwrap();
    }
}
