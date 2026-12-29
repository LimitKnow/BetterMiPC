//! 运行时进程及服务复查与手动 WebView2 工作集回收模块。
//!
//! 对外契约：
//! - `pub fn inspect(dir: &std::path::Path) -> anyhow::Result<String>`
//! - `pub fn trim_webview(dir: &std::path::Path) -> anyhow::Result<String>`
//!
//! 安全边界：
//! - 仅允许对已登记本机安装目录（且非 `files_only`）执行；入口强制复核安装登记、发布者签名与模式配置。
//! - 在独立工作线程中执行，避免阻塞调用方界面线程。
//! - Windows 以外平台安全降级，返回可读中文说明，不触发系统调用，不将未知当正常。
//! - `inspect` 严格只读；`trim_webview` 仅执行一次性、句柄绑定二次核实的 `EmptyWorkingSet`，
//!   绝不修改系统设置、服务、注册表、计划任务或文件，绝不触碰核心互联与其他应用进程。

use anyhow::Result;
use std::path::Path;

#[cfg(any(windows, test))]
mod model;
#[cfg(any(windows, test))]
mod osd_log;
#[cfg(windows)]
mod win32;

#[cfg(test)]
mod tests;

#[cfg(any(windows, test))]
use anyhow::{Context, bail};
#[cfg(windows)]
use std::path::{Component, PathBuf};
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(any(windows, test))]
const APPLIED_CONFIG_NAME: &str = "applied_config.json";

#[cfg(windows)]
static TRIM_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
struct TrimConcurrencyGuard;

#[cfg(windows)]
impl TrimConcurrencyGuard {
    fn acquire() -> Result<Self> {
        if TRIM_IN_PROGRESS
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            bail!("已有另一个 WebView2 工作集回收任务正在执行，请等待完成后重试");
        }
        Ok(Self)
    }
}

#[cfg(windows)]
impl Drop for TrimConcurrencyGuard {
    fn drop(&mut self) {
        TRIM_IN_PROGRESS.store(false, Ordering::Release);
    }
}

#[cfg(windows)]
fn run_on_worker_thread<F>(thread_name: &str, f: F) -> Result<String>
where
    F: FnOnce() -> Result<String> + Send + 'static,
{
    let handle = std::thread::Builder::new()
        .name(thread_name.to_string())
        .stack_size(4 * 1024 * 1024)
        .spawn(f)
        .context("启动运行时工作线程失败")?;
    match handle.join() {
        Ok(res) => res,
        Err(_) => bail!("运行时工作线程发生异常并已安全中止"),
    }
}

#[cfg(windows)]
fn is_permission_denied_err(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|ioe| {
            ioe.kind() == std::io::ErrorKind::PermissionDenied || ioe.raw_os_error() == Some(5)
        })
    })
}

/// 校验保险箱 `applied_config.json` 是否标记 `files_only`（纯逻辑封装以便夹具复用测试）。
#[cfg(any(windows, test))]
fn inspect_vault_for_runtime(
    abs_version_dir: &Path,
    is_elevated: bool,
) -> Result<model::VaultInspectSummary> {
    use crate::infra::backup;
    use crate::patches::services;

    #[cfg(not(windows))]
    let _ = is_elevated;

    let vault = backup::vault_root_for(abs_version_dir);
    if let Err(err) = backup::ensure_no_reparse_point(&vault) {
        #[cfg(windows)]
        if !is_elevated && is_permission_denied_err(&err) {
            return Ok(model::VaultInspectSummary::AccessDeniedUnElevated);
        }
        return Err(err);
    }

    let cfg_path = match backup::safe_join_under(&vault, APPLIED_CONFIG_NAME) {
        Ok(p) => p,
        Err(err) => {
            #[cfg(windows)]
            if !is_elevated && is_permission_denied_err(&err) {
                return Ok(model::VaultInspectSummary::AccessDeniedUnElevated);
            }
            return Err(err);
        }
    };

    let applied_config = match cfg_path.try_exists() {
        Ok(true) => match crate::config::SlimmerConfig::load_from_file(&cfg_path) {
            Ok(cfg) => {
                if cfg.files_only {
                    bail!(
                        "当前目录已标记为离线副本模式（files_only），禁止执行本机运行时检查或工作集回收"
                    );
                }
                Some(cfg)
            }
            Err(err) => {
                #[cfg(windows)]
                if !is_elevated && is_permission_denied_err(&err) {
                    return Ok(model::VaultInspectSummary::AccessDeniedUnElevated);
                }
                return Err(err).with_context(|| {
                    format!(
                        "读取已应用配置失败，无法确认非 files_only 模式：{}",
                        cfg_path.display()
                    )
                });
            }
        },
        Ok(false) => None,
        Err(ioe)
            if !is_elevated
                && (ioe.kind() == std::io::ErrorKind::PermissionDenied
                    || ioe.raw_os_error() == Some(5)) =>
        {
            return Ok(model::VaultInspectSummary::AccessDeniedUnElevated);
        }
        Err(ioe) => {
            return Err(ioe)
                .with_context(|| format!("检测已应用配置文件失败：{}", cfg_path.display()));
        }
    };

    let (has_prune_state, vault_item_count, pruned_services, pruned_exes) =
        match services::load_state_checked(abs_version_dir) {
            Ok(Some(st)) => {
                let svcs = st
                    .disabled_services
                    .keys()
                    .chain(st.deleted_services.iter())
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                let exes = st
                    .ifeo_blocked_exes
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                (true, st.total_items(), svcs, exes)
            }
            _ => (false, 0, Default::default(), Default::default()),
        };

    Ok(model::VaultInspectSummary::Accessible {
        applied_config,
        has_prune_state,
        vault_item_count,
        pruned_services,
        pruned_exes,
    })
}

/// 入口校验：确认 `dir` 为受支持且已登记的本机安装目录，且保险箱配置未标记为 `files_only`。
#[cfg(windows)]
fn validate_registered_runtime_target(dir: &Path) -> Result<model::RegisteredTarget> {
    use crate::infra::{backup, process};

    if dir.as_os_str().is_empty() {
        bail!("目标路径不能为空，仅允许检查已登记的本机小米电脑管家安装目录");
    }
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("请使用不含 .. 的完整已登记安装路径");
    }
    let abs = std::path::absolute(dir).context("无法解析目标目录绝对路径")?;
    backup::ensure_live_target(&abs)?;

    // 核验 HKLM 卸载登记匹配、受支持版本、无重解析点、文件版本匹配与小米发布者签名。
    process::require_install(&abs, false)
        .context("运行时复查与工作集回收仅允许针对已登记的本机安装目录执行（离线副本不可用）")?;

    let is_elevated = crate::elevate::is_elevated();
    let vault = inspect_vault_for_runtime(&abs, is_elevated)?;

    let canonical_dir = std::fs::canonicalize(&abs)
        .with_context(|| format!("规范化目标目录失败：{}", abs.display()))?;
    let version = canonical_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let display_dir = model::sanitize_display_path(&canonical_dir);
    let install_root = canonical_dir.parent().map(Path::to_owned);
    let display_root = install_root.as_deref().map(model::sanitize_display_path);

    Ok(model::RegisteredTarget {
        canonical_dir,
        display_dir,
        install_root,
        display_root,
        version,
        vault,
        is_elevated,
    })
}

/// 精简后进程及服务只读复查（仅允许已登记本机路径且非 `files_only`，于工作线程执行）。
#[cfg(windows)]
pub fn inspect(dir: &Path) -> Result<String> {
    let owned_dir: PathBuf = dir.to_path_buf();
    run_on_worker_thread("bettermipc-runtime-inspect", move || {
        let target = validate_registered_runtime_target(&owned_dir)?;
        model::run_inspect(&target, &win32::Win32RuntimeOs)
    })
}

/// 手动一次性回收当前已登记管家子树下、主程序全部可见窗口已隐藏且同会话的 Edge WebView2 工作集。
#[cfg(windows)]
pub fn trim_webview(dir: &Path) -> Result<String> {
    let owned_dir: PathBuf = dir.to_path_buf();
    run_on_worker_thread("bettermipc-runtime-trim", move || {
        let _guard = TrimConcurrencyGuard::acquire()?;
        let target = validate_registered_runtime_target(&owned_dir)?;
        model::run_trim_webview(&target, &win32::Win32RuntimeOs)
    })
}

/// 非 Windows 环境安全降级：不触碰系统，返回明确中文降级说明，不将未知当正常。
#[cfg(not(windows))]
pub fn inspect(_dir: &Path) -> Result<String> {
    Ok(
        "当前运行环境非 Windows，已安全降级：未执行本机进程与服务复查（仅支持 Windows 本机已登记安装，所有进程与服务状态均为未采样/未知）。"
            .to_string(),
    )
}

/// 非 Windows 环境安全降级：不执行任何回收操作，返回明确中文降级说明。
#[cfg(not(windows))]
pub fn trim_webview(_dir: &Path) -> Result<String> {
    Ok(
        "当前运行环境非 Windows，已安全降级：未执行 WebView2 工作集回收（仅支持 Windows 本机已登记安装）。"
            .to_string(),
    )
}
