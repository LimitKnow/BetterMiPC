use super::*;
use bettermipc::ops::upgrade::{self, Action, Review};

const TAB: i32 = 3;

pub(super) fn reset(win: &AppWindow) {
    win.set_upgrade_token("".into());
    win.set_upgrade_report("".into());
    win.set_upgrade_blocked(false);
    win.set_upgrade_action(0);
    win.set_upgrade_copied(false);
    win.set_upgrade_index(0);
    win.set_upgrade_profiles(Default::default());
}

pub(super) fn show_review(win: &AppWindow, review: Review, prefix: &str) {
    reset(win);
    win.set_upgrade_report(format!("{prefix}{}", review.summary()).into());
    win.set_upgrade_blocked(!review.blockers.is_empty());
    win.set_upgrade_action(review.action.map_or(0, Action::ui_code));
    win.set_upgrade_token(review.confirmation.into());
    let options: Vec<_> = review
        .profiles
        .into_iter()
        .map(|p| SnapshotOption {
            label: p.title().into(),
            key: p.id.into(),
        })
        .collect();
    win.set_upgrade_profiles(slint::ModelRc::new(slint::VecModel::from(options)));
}

#[cfg(windows)]
fn copy_text_to_clipboard(text: &str) -> anyhow::Result<()> {
    use std::ptr;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn OpenClipboard(hwnd_new_owner: *mut core::ffi::c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: *mut core::ffi::c_void)
        -> *mut core::ffi::c_void;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut core::ffi::c_void;
        fn GlobalLock(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn GlobalUnlock(h_mem: *mut core::ffi::c_void) -> i32;
        fn GlobalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    const GMEM_MOVEABLE: u32 = 0x0002;
    const CF_UNICODETEXT: u32 = 13;

    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide.len().saturating_mul(std::mem::size_of::<u16>());
    unsafe {
        if OpenClipboard(ptr::null_mut()) == 0 {
            anyhow::bail!("无法打开系统剪贴板");
        }
        let result = (|| -> anyhow::Result<()> {
            if EmptyClipboard() == 0 {
                anyhow::bail!("清空系统剪贴板失败");
            }
            let h_mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if h_mem.is_null() {
                anyhow::bail!("分配剪贴板内存失败");
            }
            let locked = GlobalLock(h_mem);
            if locked.is_null() {
                let _ = GlobalFree(h_mem);
                anyhow::bail!("锁定剪贴板内存失败");
            }
            ptr::copy_nonoverlapping(wide.as_ptr(), locked.cast::<u16>(), wide.len());
            let _ = GlobalUnlock(h_mem);
            if SetClipboardData(CF_UNICODETEXT, h_mem).is_null() {
                let _ = GlobalFree(h_mem);
                anyhow::bail!("写入系统剪贴板失败");
            }
            Ok(())
        })();
        let _ = CloseClipboard();
        result
    }
}

#[cfg(not(windows))]
fn copy_text_to_clipboard(_text: &str) -> anyhow::Result<()> {
    anyhow::bail!("仅支持在 Windows 下复制到剪贴板")
}

enum Request {
    Check,
    Confirm(Action, String),
    Load(String),
}

enum Completion {
    Checked(Review),
    Saved(Action, Vec<String>, Option<anyhow::Result<Review>>),
    Choices(SlimmerConfig, bool),
}

impl Request {
    fn run(self, dir: &std::path::Path, offline: bool) -> anyhow::Result<Completion> {
        let target = Some(dir);
        match self {
            Self::Check => Ok(Completion::Checked(upgrade::inspect(target, offline)?)),
            Self::Confirm(action, token) => {
                let logs = upgrade::execute(target, offline, action, &token)?;
                let next = match action {
                    Action::Prepare => None,
                    Action::SwitchVault | Action::Isolate | Action::CleanB1AndIsolate => {
                        Some(upgrade::inspect(target, offline))
                    }
                };
                Ok(Completion::Saved(action, logs, next))
            }
            Self::Load(id) => {
                let cfg = upgrade::load_choices(target, offline, &id)?;
                let guard_warning = !offline && upgrade::has_pending_guard_receipt(dir);
                Ok(Completion::Choices(cfg, guard_warning))
            }
        }
    }
}

fn start(win: &AppWindow, dir: Option<PathBuf>, request: Request) {
    if !win.get_target_ready()
        || win.get_busy()
        || win.get_confirm_purge_open()
        || win.get_confirm_resident_open()
        || win.get_partial_recovery_ready()
        || win.get_active_tab() != TAB
    {
        return;
    }
    let Some(dir) = dir else { return };
    let offline = win.get_files_only();
    let text = match request {
        Request::Check => "正在核对版本、备份与操作范围…",
        Request::Confirm(..) => "正在复核确认内容并执行升级迁移…",
        Request::Load(_) => "正在校验快照，并试生成新版补丁。不会写入目标文件…",
    };
    reset(win);
    win.set_busy(true);
    win.set_upgrade_report(text.into());
    let weak = win.as_weak();
    std::thread::spawn(move || {
        let result = request.run(&dir, offline);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(win) = weak.upgrade() else { return };
            win.set_busy(false);
            if win.get_target_dir().as_str() != dir.to_string_lossy()
                || win.get_files_only() != offline
            {
                reset(&win);
                return;
            }
            win.set_active_tab(TAB);
            match result {
                Ok(Completion::Checked(review)) => show_review(&win, review, ""),
                Ok(Completion::Saved(action, logs, next)) => {
                    let message = logs.join("\n");
                    win.set_log_text(message.clone().into());
                    let _ = refresh(&win, &Some(dir), Refresh::Status);
                    if matches!(
                        action,
                        Action::SwitchVault | Action::Isolate | Action::CleanB1AndIsolate
                    ) {
                        write_config_to_ui(&win, &SlimmerConfig::all_keep());
                    }
                    match next {
                        None => {
                            win.set_upgrade_report(
                                format!(
                                    "{message}\n\n下一步：请到「3. 日志与保险箱」点击「还原修改」，核对无待恢复项后再运行官方安装程序。"
                                )
                                .into(),
                            );
                        }
                        Some(Ok(review)) if win.get_target_ready() => {
                            show_review(&win, review, &format!("{message}\n\n"))
                        }
                        Some(Ok(_)) => {
                            win.set_upgrade_report(format!("{message}\n请重新选择目录。").into())
                        }
                        Some(Err(err)) => win.set_upgrade_report(
                            format!("{message}\n重新检查失败 · {err:#}").into(),
                        ),
                    }
                }
                Ok(Completion::Choices(cfg, guard_warning)) => {
                    write_config_to_ui(&win, &cfg);
                    win.set_choices_loaded(true);
                    win.set_choices_guard_warning(guard_warning);
                    win.set_active_tab(0);
                    win.set_log_text(if guard_warning {
                        "已载入旧版界面与后台选择（未应用）。互联自愈当前默认关闭，直接应用将移除已保留的登录守护；如需保留请先在「2. 后台服务与互联」重新开启。"
                            .into()
                    } else {
                        "已载入旧版界面与后台选择，未应用。请复核 B2 项；互联自愈默认关闭。"
                            .into()
                    });
                }
                Err(err) => {
                    win.set_upgrade_blocked(true);
                    win.set_upgrade_report(format!("操作未完成 · {err:#}").into());
                }
            }
        });
    });
}

pub(super) fn bind(win: &AppWindow, dir: &Rc<RefCell<Option<PathBuf>>>) {
    let weak = win.as_weak();
    let selected = dir.clone();
    win.on_check_upgrade(move || {
        if let Some(win) = weak.upgrade() {
            start(&win, selected.borrow().clone(), Request::Check);
        }
    });
    let weak = win.as_weak();
    let selected = dir.clone();
    win.on_confirm_upgrade(move || {
        if let Some(win) = weak.upgrade()
            && !win.get_upgrade_token().is_empty()
        {
            let action = match win.get_upgrade_action() {
                1 => Action::Prepare,
                2 => Action::SwitchVault,
                3 => Action::Isolate,
                4 => Action::CleanB1AndIsolate,
                _ => return,
            };
            let request = Request::Confirm(action, win.get_upgrade_token().to_string());
            start(&win, selected.borrow().clone(), request);
        }
    });
    let weak = win.as_weak();
    win.on_copy_upgrade_report(move || {
        if let Some(win) = weak.upgrade() {
            let text = win.get_upgrade_report().to_string();
            if !text.is_empty() {
                match copy_text_to_clipboard(&text) {
                    Ok(()) => win.set_upgrade_copied(true),
                    Err(err) => win.set_log_text(format!("✖ 复制升级报告失败：{err:#}").into()),
                }
            }
        }
    });
    let weak = win.as_weak();
    let selected = dir.clone();
    win.on_load_snapshot(move |id| {
        if let Some(win) = weak.upgrade() {
            start(
                &win,
                selected.borrow().clone(),
                Request::Load(id.to_string()),
            );
        }
    });
}
