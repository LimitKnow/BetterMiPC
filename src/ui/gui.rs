#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use bettermipc::config::{ServiceConfig, ServiceMode, SlimmerConfig, UiAction, UiConfig};
use bettermipc::{elevate, ops};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

slint::include_modules!();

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
        lan_continuity_fix: win.get_opt_lan_continuity_fix(),
        files_only: false,
    }
}

fn write_config_to_ui(win: &AppWindow, cfg: &SlimmerConfig) {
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
    win.set_opt_lan_continuity_fix(cfg.lan_continuity_fix);
}

fn refresh(win: &AppWindow, custom_dir: &Option<PathBuf>, sync_applied_cfg: bool) {
    match ops::detect_status(custom_dir.as_deref()) {
        Ok(st) => {
            win.set_target_dir(st.version_dir.to_string_lossy().to_string().into());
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
            let badge = if tags.is_empty() {
                format!("v{} · 原版未改", st.version_name)
            } else {
                format!("v{} · 已启用 {}", st.version_name, tags.join("+"))
            };
            win.set_status_badge(badge.into());
            win.set_micont_status_text(st.micont_health.summary_text().into());
            win.set_micont_broken(st.micont_health.is_broken());
            win.set_micont_optimal(st.micont_health.is_optimal());
            win.set_continuity_status(st.continuity_summary.into());
            win.set_continuity_warning(st.continuity_race_detected);
            win.set_vaulted_items_count(st.vaulted_items as i32);
            if sync_applied_cfg
                && let Some(applied) = &st.applied_config
            {
                write_config_to_ui(win, applied);
            }
        }
        Err(e) => {
            win.set_target_dir(format!("未检测到安装目录 ({e})").into());
            win.set_status_badge("未检测到目录".into());
            win.set_continuity_status("未检测到安装目录".into());
            win.set_continuity_warning(false);
            win.set_vaulted_items_count(0);
            let mh = bettermipc::patches::services::detect_micont_health();
            win.set_micont_status_text(mh.summary_text().into());
            win.set_micont_broken(mh.is_broken());
            win.set_micont_optimal(mh.is_optimal());
        }
    }
}

fn clear_pending_purge(win: &AppWindow, purge_ref: &RefCell<Option<PathBuf>>) {
    *purge_ref.borrow_mut() = None;
    win.set_confirm_purge_open(false);
    win.set_confirm_purge_target("".into());
}

fn main() -> anyhow::Result<()> {
    if elevate::try_relaunch_elevated()? {
        return Ok(());
    }

    let win = AppWindow::new()?;
    let custom_dir: Rc<RefCell<Option<PathBuf>>> = Rc::new(RefCell::new(None));
    let pending_purge_dir: Rc<RefCell<Option<PathBuf>>> = Rc::new(RefCell::new(None));

    write_config_to_ui(&win, &SlimmerConfig::recommended_remove());
    refresh(&win, &custom_dir.borrow(), true);

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge_dir.clone();
        win.on_pick_dir(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() || win.get_confirm_purge_open() {
                return;
            }
            if let Some(folder) = rfd::FileDialog::new()
                .set_title("选择小米电脑管家安装目录或 6.0.0.39 版本目录")
                .pick_folder()
            {
                clear_pending_purge(&win, purge_ref.as_ref());
                *dir_ref.borrow_mut() = Some(folder);
                refresh(&win, &dir_ref.borrow(), true);
            }
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        win.on_refresh_status(move || {
            if let Some(win) = w.upgrade()
                && !win.get_busy()
            {
                refresh(&win, &dir_ref.borrow(), false);
            }
        });
    }

    {
        let w = win.as_weak();
        win.on_preset_recommended(move || {
            if let Some(win) = w.upgrade()
                && !win.get_busy()
            {
                write_config_to_ui(&win, &SlimmerConfig::recommended_remove());
                win.set_log_text("已切换为「推荐：全面移除」预设（12 处通用冗余界面移除 + B2 永久移除冗余服务 + 双层局域网互联修复；首页电池卡默认保留，台式机可单独设为移除，核心互联三件套锁定保护）。".into());
            }
        });
    }

    {
        let w = win.as_weak();
        win.on_preset_hide(move || {
            if let Some(win) = w.upgrade()
                && !win.get_busy()
            {
                write_config_to_ui(&win, &SlimmerConfig::conservative_hide());
                win.set_log_text("已切换为「保守：全隐藏/B1禁用」预设（不修改 main.js 源码、不删除任何文件 + 双层局域网互联修复；首页电池卡默认保留，台式机可单独设为隐藏）。".into());
            }
        });
    }

    {
        let w = win.as_weak();
        win.on_preset_keep(move || {
            if let Some(win) = w.upgrade()
                && !win.get_busy()
            {
                write_config_to_ui(&win, &SlimmerConfig::all_keep());
                win.set_log_text("已切换为「全部保留」预设。".into());
            }
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge_dir.clone();
        win.on_apply_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() {
                return;
            }
            clear_pending_purge(&win, purge_ref.as_ref());
            let cfg = read_config_from_ui(&win);
            let dir = dir_ref.borrow().clone();
            win.set_busy(true);
            win.set_active_tab(2);
            win.set_log_text("正在关闭占用进程并应用 A1/A2/A3/B1/B2 与局域网互联修改...".into());

            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::apply_all(dir.as_deref(), &cfg, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        match res {
                            Ok(lines) => win.set_log_text(lines.join("\n").into()),
                            Err(e) => win.set_log_text(format!("✖ 执行失败：\n{e:#}").into()),
                        }
                        win.set_busy(false);
                        refresh(&win, &dir, true);
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge_dir.clone();
        win.on_revert_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() {
                return;
            }
            clear_pending_purge(&win, purge_ref.as_ref());
            let dir = dir_ref.borrow().clone();
            win.set_busy(true);
            win.set_active_tab(2);
            win.set_log_text("正在执行一键完整还原...".into());

            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::revert_all(dir.as_deref(), false, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        match res {
                            Ok(lines) => win.set_log_text(lines.join("\n").into()),
                            Err(e) => win.set_log_text(format!("✖ 还原失败：\n{e:#}").into()),
                        }
                        win.set_busy(false);
                        refresh(&win, &dir, false);
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge_dir.clone();
        win.on_repair_micont_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() {
                return;
            }
            clear_pending_purge(&win, purge_ref.as_ref());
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
                            Err(e) => win.set_log_text(format!("✖ 修复互联服务失败：\n{e:#}").into()),
                        }
                        win.set_busy(false);
                        refresh(&win, &dir, false);
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge_dir.clone();
        win.on_continuity_apply_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() {
                return;
            }
            clear_pending_purge(&win, purge_ref.as_ref());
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
                            Err(e) => win.set_log_text(format!("✖ 启用双层互联自愈失败：\n{e:#}").into()),
                        }
                        win.set_busy(false);
                        refresh(&win, &dir, false);
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge_dir.clone();
        win.on_continuity_revert_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() {
                return;
            }
            clear_pending_purge(&win, purge_ref.as_ref());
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
                            Err(e) => win.set_log_text(format!("✖ 撤销双层互联自愈失败：\n{e:#}").into()),
                        }
                        win.set_busy(false);
                        refresh(&win, &dir, false);
                    }
                });
            });
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge_dir.clone();
        win.on_purge_vault_clicked(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() {
                return;
            }
            let dir = dir_ref.borrow().clone();
            match ops::detect_status(dir.as_deref()) {
                Ok(st) => {
                    win.set_confirm_purge_target(
                        st.version_dir.to_string_lossy().to_string().into(),
                    );
                    win.set_vaulted_items_count(st.vaulted_items as i32);
                    *purge_ref.borrow_mut() = Some(st.version_dir);
                    win.set_confirm_purge_open(true);
                }
                Err(e) => {
                    *purge_ref.borrow_mut() = None;
                    win.set_confirm_purge_open(false);
                    win.set_log_text(format!("✖ 无法定位待清空的保险箱目录：\n{e:#}").into());
                }
            }
        });
    }

    {
        let w = win.as_weak();
        let purge_ref = pending_purge_dir.clone();
        win.on_cancel_purge_vault(move || {
            if let Some(win) = w.upgrade() {
                clear_pending_purge(&win, purge_ref.as_ref());
            } else {
                *purge_ref.borrow_mut() = None;
            }
        });
    }

    {
        let w = win.as_weak();
        let dir_ref = custom_dir.clone();
        let purge_ref = pending_purge_dir.clone();
        win.on_confirm_purge_vault(move || {
            let Some(win) = w.upgrade() else { return };
            if win.get_busy() {
                return;
            }
            let confirmed_dir = purge_ref.borrow_mut().take();
            win.set_confirm_purge_open(false);
            win.set_confirm_purge_target("".into());
            let Some(target_dir) = confirmed_dir else {
                win.set_log_text("✖ 清空保险箱已取消：未锁定待确认的目标目录。".into());
                return;
            };
            let current_dir = dir_ref.borrow().clone();
            win.set_busy(true);
            win.set_log_text(
                format!(
                    "正在清空隔离保险箱并同步清理备份索引（目标：{}）...",
                    target_dir.display()
                )
                .into(),
            );

            let w_done = win.as_weak();
            std::thread::spawn(move || {
                let res = ops::purge_vault(Some(&target_dir));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w_done.upgrade() {
                        match res {
                            Ok(lines) => win.set_log_text(lines.join("\n").into()),
                            Err(e) => win.set_log_text(format!("✖ 清空保险箱失败：\n{e:#}").into()),
                        }
                        win.set_busy(false);
                        refresh(&win, &current_dir, false);
                    }
                });
            });
        });
    }

    win.run()?;
    Ok(())
}
