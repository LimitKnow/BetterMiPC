//! 小米电脑管家 6.0 目录自动探测与进程安全管理。

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_INSTALL_ROOT: &str = r"C:\Program Files\MI\XiaomiPCManager";

pub const PROC_UI_SHELL: &[&str] = &[
    "XiaomiPCManager",
    "XiaomiPcHost",
    "XiaomiHost",
    "XiaomiClipboard",
    "OSDLauncher",
    "OSDUtility",
    "XaAppStore",
    "PcyybAssistant",
    "FixServiceTool",
];

pub const PROC_OPTIONAL_SMARTSHARE: &[&str] = &[
    "MiPCAudio",
    "MiPlayCastService",
    "MAFSvr",
    "MiDistributedCameraBroker",
    "MiDistributedCameraBroker32",
    "MiSmartShareHandoff",
    "handoff_svc",
    "dist_service",
    "DistributedService",
    "distfile",
    "SambaServer",
    "mistreamservice",
];

pub fn find_install_root() -> Option<PathBuf> {
    let default = PathBuf::from(DEFAULT_INSTALL_ROOT);
    if default.is_dir() {
        return Some(default);
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        let p = Path::new(&pf).join("MI").join("XiaomiPCManager");
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

pub fn parse_version(s: &str) -> Option<Vec<u64>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let parts: Vec<u64> = s
        .split('.')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<_>>()?;
    if parts.len() >= 2 { Some(parts) } else { None }
}

/// 扫描安装根目录下最高版本目录（如 `6.0.0.39`），并返回其余旧版本目录列表。
pub fn detect_versions(root: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
    let mut dirs: Vec<(Vec<u64>, PathBuf)> = Vec::new();
    for entry in fs::read_dir(root).with_context(|| format!("无法读取目录: {}", root.display()))? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(ver) = parse_version(&name) {
            dirs.push((ver, entry.path()));
        }
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    let latest = dirs
        .pop()
        .map(|(_, p)| p)
        .ok_or_else(|| anyhow::anyhow!("在 {} 下未找到任何版本目录", root.display()))?;
    let older = dirs.into_iter().map(|(_, p)| p).collect();
    Ok((latest, older))
}

/// 若传入的是版本号目录本身（包含 `XiaomiPCManager.exe` 或 `dist\index.html`），直接使用；
/// 否则按产品根目录解析出最新版本目录。
pub fn resolve_version_dir(override_dir: Option<&Path>) -> Result<(PathBuf, Vec<PathBuf>)> {
    if let Some(p) = override_dir {
        if p.join("XiaomiPCManager.exe").is_file() || p.join("dist").is_dir() {
            let older = p
                .parent()
                .and_then(|parent| detect_versions(parent).ok())
                .map(|(latest, olds)| {
                    if latest == p {
                        olds
                    } else {
                        Vec::new()
                    }
                })
                .unwrap_or_default();
            return Ok((p.to_path_buf(), older));
        }
        return detect_versions(p);
    }
    let root = find_install_root()
        .ok_or_else(|| anyhow::anyhow!("未检测到小米电脑管家安装目录 ({DEFAULT_INSTALL_ROOT})"))?;
    detect_versions(&root)
}

#[cfg(windows)]
pub fn kill_by_names(names: &[&str]) -> usize {
    use sysinfo::{ProcessesToUpdate, System};

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let my_pid = sysinfo::get_current_pid().ok();
    let mut killed = 0;

    for proc in sys.processes().values() {
        if Some(proc.pid()) == my_pid {
            continue;
        }
        let pname = proc.name().to_string_lossy();
        let stem = pname.strip_suffix(".exe").unwrap_or(&pname);
        if names.iter().any(|n| n.eq_ignore_ascii_case(stem)) && proc.kill() {
            killed += 1;
        }
    }
    if killed > 0 {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    killed
}

#[cfg(not(windows))]
pub fn kill_by_names(_names: &[&str]) -> usize {
    0
}
