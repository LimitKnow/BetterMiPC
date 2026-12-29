//! 独立无框液态玻璃窗体集成模块（零额外依赖、无头测试安全）。
//!
//! 接入 `src/ui/gui.rs`（仅需 2 处，共 3 行）：
//! 1. 在 `mod wizard;` 下方新增：
//!    ```rust
//!    #[path = "window_chrome.rs"]
//!    mod window_chrome;
//!    ```
//! 2. 在 `let win = AppWindow::new()?;` 之后、`win.run()?;` 之前调用：
//!    ```rust
//!    window_chrome::bind(&win);
//!    ```
//!
//! 职责边界：
//! - 窗口拖动（`WindowMoveArea`）、双击最大化/还原、8 向边缘缩放（`resize-border-width`）、
//!   最小化、最大化/还原图标切换与关闭按钮均由 Slint 1.18 原生能力在 `app.slint` 中直接完成。
//! - 本模块补充两项 OS 级防护与质感：
//!   1. `on_close_requested` 拦截：`busy == true` 时同时阻断右上角关闭按钮、Alt+F4 与任务栏关闭；
//!   2. Windows 11 DWM 暗色圆角外框抛光（`DWMWA_USE_IMMERSIVE_DARK_MODE`、`DWMWCP_ROUND`、
//!      深石墨蓝细边 `DWMWA_BORDER_COLOR`，在 Windows 10 或无头测试环境下安全静默降级）。

use super::AppWindow;
use slint::{CloseRequestResponse, ComponentHandle};

/// 绑定窗口级关闭保护（`busy` 门禁）与 Windows 暗色无框 DWM 抛光。
pub(super) fn bind(win: &AppWindow) {
    let weak = win.as_weak();
    win.window().on_close_requested(move || {
        if let Some(win) = weak.upgrade()
            && win.get_busy()
        {
            return CloseRequestResponse::KeepWindowShown;
        }
        CloseRequestResponse::HideWindow
    });

    #[cfg(windows)]
    schedule_windows_dwm_polish(win);
}

#[cfg(windows)]
fn schedule_windows_dwm_polish(win: &AppWindow) {
    let weak = win.as_weak();
    // 使用轻量一次性定时器，在事件循环启动并创建原生 HWND 后应用 DWM 暗色圆角抛光；
    // 在无头软件测试（无运行中的事件循环 / 无可见顶层 HWND）中安全静默。
    slint::Timer::single_shot(std::time::Duration::from_millis(60), move || {
        let Some(win) = weak.upgrade() else {
            return;
        };
        if !win.window().is_visible() {
            return;
        }
        apply_current_thread_dwm_polish();
    });
}

#[cfg(windows)]
fn apply_current_thread_dwm_polish() {
    use core::ffi::c_void;
    use std::mem::size_of;

    type Hwnd = *mut c_void;
    type EnumProc = unsafe extern "system" fn(Hwnd, isize) -> i32;

    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWCP_ROUND: u32 = 2;
    // COLORREF (0x00BBGGRR) 对应深石墨蓝边界 #1c2b44，避免 Windows 11 默认亮灰外框
    const DARK_GRAPHITE_BORDER_COLORREF: u32 = 0x00442B1C;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThreadId() -> u32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn EnumThreadWindows(dw_thread_id: u32, lpfn: EnumProc, lparam: isize) -> i32;
        fn IsWindowVisible(hwnd: Hwnd) -> i32;
        fn GetAncestor(hwnd: Hwnd, ga_flags: u32) -> Hwnd;
    }

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: Hwnd,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    const GA_ROOT: u32 = 2;

    unsafe extern "system" fn on_thread_window(hwnd: Hwnd, lparam: isize) -> i32 {
        unsafe {
            if hwnd.is_null() || IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            if GetAncestor(hwnd, GA_ROOT) != hwnd {
                return 1;
            }
            let out = lparam as *mut Hwnd;
            if !out.is_null() {
                *out = hwnd;
                return 0;
            }
            1
        }
    }

    unsafe {
        let mut target: Hwnd = core::ptr::null_mut();
        let tid = GetCurrentThreadId();
        let _ = EnumThreadWindows(tid, on_thread_window, (&mut target as *mut Hwnd) as isize);
        if target.is_null() {
            return;
        }

        let dark_mode: i32 = 1;
        let _ = DwmSetWindowAttribute(
            target,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_mode as *const i32).cast::<c_void>(),
            size_of::<i32>() as u32,
        );

        let corner_pref: u32 = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            target,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner_pref as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );

        let border_color: u32 = DARK_GRAPHITE_BORDER_COLORREF;
        let _ = DwmSetWindowAttribute(
            target,
            DWMWA_BORDER_COLOR,
            (&border_color as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
    }
}
