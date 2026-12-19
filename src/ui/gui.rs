#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use bettermipc::config::{ServiceConfig, ServiceMode, SlimmerConfig, UiAction, UiConfig};
use bettermipc::patches::services::PurgePlan;
use bettermipc::{elevate, ops};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

slint::include_modules!();
#[path = "upgrade.rs"]
mod wizard;

fn read_config_from_ui(win: &AppWindow) -> SlimmerConfig {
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
            osd: ServiceMode::from_index(win.get_svc_osd()),
            anti_resurrect: ServiceMode::from_index(win.get_svc_anti_resurrect()),
            disk_cleanup: ServiceMode::from_index(win.get_svc_disk_cleanup()),
        },
        lan_continuity_fix: !win.get_files_only() && win.get_opt_lan_continuity_fix(),
        files_only: win.get_files_only(),
    }
}

fn write_config_to_ui(win: &AppWindow, cfg: &SlimmerConfig) {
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
    // 执行范围由目标目录决定，预设只改变选项。
    win.set_opt_lan_continuity_fix(!win.get_files_only() && cfg.lan_continuity_fix);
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
    }
}

fn refresh(win: &AppWindow, custom_dir: &Option<PathBuf>, reason: Refresh) -> Option<PathBuf> {
    wizard::reset(win);
    match ops::detect_status(custom_dir.as_deref()) {
        Ok(st) => {
            let reason = if !win.get_target_ready() || custom_dir.as_ref() != Some(&st.version_dir)
            {
                Refresh::Select
            } else {
                reason
            };
            load_target_options(win, st.files_only, st.applied_config.as_ref(), reason);
            win.set_upgrade_required(st.upgrade_required);
            win.set_target_ready(true);
            win.set_target_dir(st.version_dir.to_string_lossy().to_string().into());
            win.set_vault_warning(st.vault_warning.unwrap_or_default().into());
            if st.upgrade_required {
                write_config_to_ui(win, &SlimmerConfig::all_keep());
                win.set_active_tab(3);
                win.set_log_text("已暂停应用、还原与清空，请先使用升级助手。".into());
            } else if st.isolated_vault
                && st.applied_config.is_none()
                && reason == Refresh::Select
                && !ops::upgrade::has_applied_once(&st.version_dir)
                && ops::upgrade::has_available_profiles(&st.version_dir, st.files_only)
            {
                write_config_to_ui(win, &SlimmerConfig::all_keep());
                win.set_active_tab(3);
                win.set_log_text(
                    "新版保险箱尚无已应用配置。请检查升级快照或手动选择精简项。".into(),
                );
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
                win.set_log_text(
                    format!("{source}。目标目录为 {}", st.version_dir.display()).into(),
                );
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
                        "⚠ 检测到目标目录仍有后台/托盘进程运行（{}）：直接执行 B2 移除服务易触发待删锁定（DeleteFlag=1），建议先从系统托盘彻底退出小米电脑管家。",
                        st.resident_processes.join("、")
                    )
                    .into(),
                );
            } else {
                win.set_resident_warning("".into());
            }
            Some(st.version_dir)
        }
        Err(e) => {
            win.set_upgrade_required(false);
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

type PendingApply = std::sync::Mutex<Option<(Option<PathBuf>, SlimmerConfig)>>;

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

fn can_modify(win: &AppWindow) -> bool {
    win.get_target_ready()
        && !win.get_busy()
        && !win.get_confirm_purge_open()
        && !win.get_confirm_resident_open()
        && !win.get_upgrade_required()
}

fn spawn_apply(win: &AppWindow, dir: Option<PathBuf>, cfg: SlimmerConfig, kill_resident: bool) {
    win.set_busy(true);
    win.set_active_tab(2);
    win.set_log_text(
        if cfg.files_only {
            "正在应用离线文件修改..."
        } else if kill_resident {
            "正在结束目标目录驻留进程并应用所选配置..."
        } else {
            "正在应用所选配置..."
        }
        .into(),
    );

    let w_done = win.as_weak();
    std::thread::spawn(move || {
        let res = ops::apply_all_with_options(dir.as_deref(), &cfg, false, kill_resident, false);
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
    let custom_dir = Rc::new(RefCell::new(refresh(&win, &None, Refresh::Select)));
    wizard::bind(&win, &custom_dir);
    let pending_purge = std::sync::Arc::new(std::sync::Mutex::new(None));
    let pending_apply: std::sync::Arc<PendingApply> =
        std::sync::Arc::new(std::sync::Mutex::new(None));

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge.clone();
        let apply_ref = pending_apply.clone();
        win.on_pick_dir(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() || win.get_confirm_purge_open() || win.get_confirm_resident_open() {
                return;
            }
            if let Some(folder) = rfd::FileDialog::new()
                .set_title("选择小米电脑管家安装目录或版本目录（6.0.0.39 / 6.0.2.30）")
                .pick_folder()
            {
                clear_pending_purge(&win, purge_ref.as_ref());
                clear_pending_resident(&win, apply_ref.as_ref());
                *dir_ref.borrow_mut() = refresh(&win, &Some(folder), Refresh::Select);
            }
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        win.on_refresh_status(move || {
            if let Some(win) = w.upgrade()
                && !win.get_busy()
                && !win.get_confirm_purge_open()
                && !win.get_confirm_resident_open()
            {
                let target = refresh(&win, &dir_ref.borrow(), Refresh::Status);
                *dir_ref.borrow_mut() = target;
            }
        });
    }

    {
        let w = win.as_weak();
        win.on_preset_recommended(move || {
            if let Some(win) = w.upgrade()
                && can_modify(&win)
            {
                write_config_to_ui(&win, &SlimmerConfig::recommended_remove());
                win.set_log_text(
                    "已切换为推荐预设，保留首页电池卡，B2 移除 OSD 和工具页 OSD 设置。".into(),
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
                write_config_to_ui(&win, &SlimmerConfig::conservative_hide());
                win.set_log_text(
                    "已切换为保守预设。OSD 默认使用 B2 移除，包括工具页 OSD 设置。如需保留，请在后台服务页修改。".into(),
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
                win.set_log_text("已切换为「全部保留」预设。".into());
            }
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let apply_ref = pending_apply.clone();
        win.on_apply_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_modify(&win) {
                return;
            }
            let cfg = read_config_from_ui(&win);
            let dir = dir_ref.borrow().clone();
            if !cfg.files_only
                && cfg.services.has_b2_win_services()
                && let Ok(resident) = ops::detect_resident_processes(dir.as_deref(), &cfg)
                && !resident.is_empty()
            {
                *apply_ref.lock().unwrap() = Some((dir, cfg));
                win.set_resident_prompt(
                    format!(
                        "检测到目标目录当前仍有驻留进程在运行：\n{}\n\n本轮配置包含 Windows 服务 B2 永久移除（netfilter2 / 音频妙播 / 分布式接力）。若托盘或互联宿主仍持有服务句柄，执行 sc delete 极易触发待删锁定（DeleteFlag=1）。\n\n建议操作：\n1. 点击「取消（先从托盘退出）」并从任务栏右下角托盘彻底退出小米电脑管家后重试；\n2. 或点击「结束后台进程并继续」由 BetterMiPC 结束上述目标目录进程后继续应用。",
                        resident.join("\n")
                    )
                    .into(),
                );
                win.set_confirm_resident_open(true);
                win.set_active_tab(2);
                return;
            }
            spawn_apply(&win, dir, cfg, false);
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
            let Some((dir, cfg)) = pending else {
                win.set_log_text("✖ 待确认应用上下文已失效，请重新点击「应用到本机」。".into());
                return;
            };
            spawn_apply(&win, dir, cfg, kill_resident);
        };
        let keep_exec = confirm_exec.clone();
        win.on_apply_keep_resident(move || keep_exec(false));
        win.on_apply_kill_resident(move || confirm_exec(true));
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        win.on_revert_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if !can_modify(&win) {
                return;
            }
            let dir = dir_ref.borrow().clone();
            win.set_busy(true);
            win.set_active_tab(2);
            let files_only = win.get_files_only();
            win.set_log_text(
                if files_only {
                    "正在还原离线文件..."
                } else {
                    "正在还原并核对剩余记录..."
                }
                .into(),
            );

            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::revert_all(dir.as_deref(), files_only, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        match res {
                            Ok(lines) => win.set_log_text(lines.join("\n").into()),
                            Err(e) => win.set_log_text(format!("✖ 还原失败：\n{e:#}").into()),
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
                before_install: true,
                created_at: "2026-12-19 22:00".into(),
                summary: "界面12项 · 后台10组".into(),
            },
            ops::upgrade::Profile {
                id: "c".repeat(64),
                before_install: false,
                created_at: String::new(),
                summary: String::new(),
            },
        ];
        win.set_upgrade_required(false);
        win.set_status_badge("v6.0.2.30 · 未检测到补丁".into());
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

        win.hide().unwrap();
    }
}
