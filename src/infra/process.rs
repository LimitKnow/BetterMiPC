//! 小米电脑管家 6.0 目录自动探测与进程安全管理。

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_INSTALL_ROOT: &str = r"C:\Program Files\MI\XiaomiPCManager";

use super::backup;
use anyhow::bail;
#[cfg(windows)]
mod identity;

pub const VERSION_60230: &str = "6.0.2.30";
pub const SUPPORTED_VERSIONS: [&str; 2] = ["6.0.0.39", VERSION_60230];

pub fn is_supported_version(version: &str) -> bool {
    SUPPORTED_VERSIONS.contains(&version)
}

pub fn find_install_root() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(dir) = identity::registered_dir() {
        return dir.parent().map(Path::to_owned);
    }
    let root = PathBuf::from(DEFAULT_INSTALL_ROOT);
    root.is_dir().then_some(root)
}

pub fn parse_version(s: &str) -> Option<Vec<u64>> {
    let v = s
        .split('.')
        .map(|p| {
            if !p.bytes().all(|c| c.is_ascii_digit()) || (p.starts_with('0') && p.len() > 1) {
                return None;
            }
            p.parse::<u16>().ok().map(u64::from)
        })
        .collect::<Option<Vec<_>>>()?;
    (v.len() == 4).then_some(v)
}

fn check_path(p: &Path) -> Result<()> {
    for part in p.ancestors().filter(|x| x.parent().is_some()) {
        backup::ensure_no_reparse_point(part)?;
    }
    if !p.is_dir() {
        bail!("找不到目标目录：{}", p.display())
    }
    Ok(())
}

pub(crate) fn verify_publisher(p: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        identity::verify_publisher(p)
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        bail!("需要在 Windows 上确认程序发布者签名")
    }
}

pub fn verify_product(dir: &Path) -> Result<()> {
    check_path(dir)?;
    let exe = backup::safe_join_under(dir, "XiaomiPCManager.exe")?;
    let version = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if parse_version(version).is_none()
        || !exe.is_file()
        || !backup::safe_join_under(dir, "XiaomiPCManager.dll")?.is_file()
    {
        bail!("无法确认小米电脑管家版本目录：{}", dir.display())
    }
    #[cfg(windows)]
    {
        if identity::version(&exe)? != version {
            bail!("管家可执行文件版本和目录名不一致")
        }
        identity::verify_publisher(&exe)?;
        Ok(())
    }
    #[cfg(not(windows))]
    bail!("需要在 Windows 上确认管家版本")
}

pub fn verify_older_version(current: &Path, old: &Path) -> Result<()> {
    let number = |dir: &Path| {
        dir.file_name()
            .and_then(|n| n.to_str())
            .and_then(parse_version)
            .context("版本目录名无效")
    };
    if old.parent() != current.parent() || number(old)? >= number(current)? {
        bail!("拒绝处理不同安装根或非旧版本目录：{}", old.display())
    }
    verify_product(old)
}

pub fn require_copy(dir: &Path) -> Result<()> {
    check_path(dir)?;
    #[cfg(windows)]
    if let Some(real) = identity::registered_dir()
        && fs::canonicalize(real.parent().context("登记路径无效")?)?
            == fs::canonicalize(dir.parent().context("副本路径无效")?)?
    {
        bail!("离线模式不能使用实际安装根中的目录，请将版本目录复制到单独的临时目录")
    }
    Ok(())
}

pub fn require_install(dir: &Path, check_core: bool) -> Result<()> {
    #[cfg(windows)]
    {
        let registered = identity::registered_dir()
            .context("未找到当前小米电脑管家安装登记，副本请使用 --files-only")?;
        if !dir
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_supported_version)
            || fs::canonicalize(&registered)? != fs::canonicalize(dir)?
        {
            bail!(
                "仅允许对已登记的 {} 安装目录修改系统。副本请使用 --files-only",
                SUPPORTED_VERSIONS.join(" 或 ")
            )
        }
        verify_product(dir)?;
        if check_core {
            let exe = backup::safe_join_under(dir, "MiSmartShare/micont_service.exe")?;
            identity::verify_publisher(&exe)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (dir, check_core);
        bail!("系统操作仅支持 Windows")
    }
}

/// 只列出文件版本与目录匹配、带受信任发布者签名的管家。无关数字目录不会入选。
pub fn detect_versions(root: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
    check_path(root)?;
    let mut versions = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && let Some(ver) = parse_version(&entry.file_name().to_string_lossy())
            && verify_product(&entry.path()).is_ok()
        {
            versions.push((ver, entry.path()));
        }
    }
    versions.sort_by(|a, b| a.0.cmp(&b.0));
    let latest = versions
        .pop()
        .context("未找到可验证的管家版本目录。离线测试请直接选择副本的版本目录")?
        .1;
    Ok((latest, versions.into_iter().map(|x| x.1).collect()))
}

/// 指定版本目录不扫描父目录。只有选择产品根时才枚举候选旧版。
pub fn resolve_version_dir(override_dir: Option<&Path>) -> Result<(PathBuf, Vec<PathBuf>)> {
    if let Some(dir) = override_dir {
        let dir = std::path::absolute(dir)?;
        backup::ensure_live_target(&dir)?;
        if dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!("请使用不含 .. 的完整目标路径")
        }
        check_path(&dir)?;
        if dir.join("XiaomiPCManager.exe").is_file() || dir.join("dist").is_dir() {
            return Ok((dir, Vec::new()));
        }
        return detect_versions(&dir);
    }
    #[cfg(windows)]
    if let Some(dir) = identity::registered_dir() {
        check_path(&dir)?;
        return Ok((dir, Vec::new()));
    }
    detect_versions(&find_install_root().context("未检测到小米电脑管家安装目录")?)
}

#[cfg(windows)]
fn matches_exe_name(path: &Path, names: &[&str]) -> bool {
    let file_name = path.file_name().and_then(|s| s.to_str());
    let file_stem = path.file_stem().and_then(|s| s.to_str());
    names.iter().any(|target| {
        file_name.is_some_and(|n| n.eq_ignore_ascii_case(target))
            || file_stem.is_some_and(|s| s.eq_ignore_ascii_case(target))
    })
}

#[cfg(windows)]
fn matching_processes_in_dir(base: &Path, names: &[&str]) -> Vec<(u32, String)> {
    use sysinfo::{ProcessesToUpdate, System};
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    sys.processes()
        .values()
        .filter_map(|p| {
            let path = fs::canonicalize(p.exe()?).ok()?;
            if !path.starts_with(base) || !matches_exe_name(&path, names) {
                return None;
            }
            let exe_name = path.file_name()?.to_str()?.to_string();
            Some((p.pid().as_u32(), exe_name))
        })
        .collect()
}

/// 枚举目标目录内正在运行的指定进程文件名（去重且排序）。
#[cfg(windows)]
pub fn list_running_in_dir(dir: &Path, names: &[&str]) -> Result<Vec<String>> {
    if names.is_empty() || !dir.is_dir() {
        return Ok(Vec::new());
    }
    let base = fs::canonicalize(dir)?;
    let found: std::collections::BTreeSet<String> = matching_processes_in_dir(&base, names)
        .into_iter()
        .map(|(_, exe)| exe)
        .collect();
    Ok(found.into_iter().collect())
}

#[cfg(not(windows))]
pub fn list_running_in_dir(_dir: &Path, _names: &[&str]) -> Result<Vec<String>> {
    Ok(Vec::new())
}

/// 仅对已核验位于目标目录内的指定驻留进程执行终止（用于用户明确确认后的服务/文件解锁）。
#[cfg(windows)]
pub fn terminate_in_dir(dir: &Path, names: &[&str]) -> Result<Vec<String>> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    if names.is_empty() || !dir.is_dir() {
        return Ok(Vec::new());
    }
    let base = fs::canonicalize(dir)?;
    let candidates = matching_processes_in_dir(&base, names);
    let self_pid = std::process::id();
    let mut terminated = std::collections::BTreeSet::new();

    for (pid, _) in candidates {
        if pid == self_pid {
            continue;
        }
        let handle = unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if handle.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                continue;
            }
            return Err(err).with_context(|| format!("打开目标进程 (PID={pid}) 失败"));
        }

        let res = (|| -> Result<Option<String>> {
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = unsafe {
                QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
            };
            if ok == 0 || len == 0 {
                return Ok(None);
            }
            let image_path = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
            let Ok(canon) = fs::canonicalize(&image_path) else {
                return Ok(None);
            };
            if !canon.starts_with(&base) || !matches_exe_name(&canon, names) {
                return Ok(None);
            }
            let exe_name = canon
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            if unsafe { TerminateProcess(handle, 1) } == 0 {
                let err = std::io::Error::last_os_error();
                if unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0 {
                    return Ok(None);
                }
                return Err(err).with_context(|| format!("结束进程 {exe_name} (PID={pid}) 失败"));
            }
            let _ = unsafe { WaitForSingleObject(handle, 2000) };
            Ok(Some(exe_name))
        })();

        unsafe {
            let _ = CloseHandle(handle);
        }
        if let Some(exe_name) = res? {
            terminated.insert(exe_name);
        }
    }

    Ok(terminated.into_iter().collect())
}

#[cfg(not(windows))]
pub fn terminate_in_dir(_dir: &Path, _names: &[&str]) -> Result<Vec<String>> {
    Ok(Vec::new())
}

/// 只向目标程序的可见主窗口请求关闭。WinForms NotifyIcon 还会创建隐藏顶层窗口，
/// 单独关闭它会让托盘图标消失，即使管家本身仍在运行。返回实际发出请求的窗口数。
#[cfg(windows)]
pub fn close_windows(dir: &Path, names: &[&str]) -> Result<usize> {
    if names.is_empty() {
        return Ok(0);
    }
    let base = fs::canonicalize(dir)?;
    let pids: Vec<u32> = matching_processes_in_dir(&base, names)
        .into_iter()
        .map(|(pid, _)| pid)
        .collect();
    if pids.is_empty() {
        return Ok(0);
    }
    let count = request_main_window_close(&pids)?;
    if count > 0 {
        std::thread::sleep(std::time::Duration::from_millis(600));
    }
    Ok(count)
}

#[cfg(windows)]
fn request_main_window_close(pids: &[u32]) -> Result<usize> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GW_OWNER, GWL_EXSTYLE, GetWindow, GetWindowLongW, GetWindowTextLengthW,
        GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE, WS_EX_TOOLWINDOW,
    };
    struct Targets<'a> {
        pids: &'a [u32],
        notified: Vec<u32>,
    }
    unsafe extern "system" fn close(
        hwnd: windows_sys::Win32::Foundation::HWND,
        param: isize,
    ) -> i32 {
        // EnumWindows 同步回调。每个进程至多发送一次，不向托盘、弹窗或无标题的辅助窗口广播。
        unsafe {
            let targets = &mut *(param as *mut Targets<'_>);
            let mut id = 0;
            GetWindowThreadProcessId(hwnd, &mut id);
            if targets.pids.contains(&id)
                && !targets.notified.contains(&id)
                && IsWindowVisible(hwnd) != 0
                && GetWindow(hwnd, GW_OWNER).is_null()
                && GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_TOOLWINDOW == 0
                && GetWindowTextLengthW(hwnd) > 0
                && PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0
            {
                targets.notified.push(id);
            }
        }
        1
    }
    let mut targets = Targets {
        pids,
        notified: Vec::new(),
    };
    if unsafe { EnumWindows(Some(close), (&mut targets as *mut Targets<'_>) as isize) } == 0 {
        return Err(std::io::Error::last_os_error()).context("枚举可见主窗口失败");
    }
    Ok(targets.notified.len())
}
#[cfg(not(windows))]
pub fn close_windows(_: &Path, _: &[&str]) -> Result<usize> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn hidden_tray_window_does_not_receive_close() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, MSG, PM_REMOVE, PeekMessageW, WM_CLOSE,
        };
        let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let title: Vec<u16> = "Hidden tray fixture\0".encode_utf16().collect();
        // 仅创建本测试进程的不可见顶层窗口，不接触真实管家。
        unsafe {
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                1,
                1,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            assert!(!hwnd.is_null());
            let result = request_main_window_close(&[std::process::id()]);
            let mut msg: MSG = std::mem::zeroed();
            let posted = PeekMessageW(&mut msg, hwnd, WM_CLOSE, WM_CLOSE, PM_REMOVE);
            DestroyWindow(hwnd);
            assert_eq!(result.unwrap(), 0);
            assert_eq!(posted, 0);
        }
    }
    #[test]
    fn support_is_exact_and_independent_of_directory_syntax() {
        for version in ["6.0.0.39", "6.0.2.30"] {
            assert!(is_supported_version(version));
        }
        for version in [
            "6.0.2.29",
            "6.0.2.31",
            "06.0.2.30",
            "6.0.2.030",
            "6.0.2.30 ",
            "6.0.0.40",
            "6.0",
            "",
        ] {
            assert!(!is_supported_version(version), "{version}");
        }
        assert!(parse_version("6.0.2.31").is_some());
    }

    #[test]
    fn old_version_requires_a_product() {
        assert!(parse_version("1.0").is_none());
        assert!(parse_version("6.0.0.39").is_some());
        assert!(parse_version("06.0.0.39").is_none());
        let root = std::env::temp_dir().join(format!("bm-unrelated-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let fake = root.join("5.3.2.401");
        fs::create_dir_all(fake.join("dist")).unwrap();
        fs::write(fake.join("XiaomiPCManager.exe"), b"other").unwrap();
        fs::write(fake.join("XiaomiPCManager.dll"), b"other").unwrap();
        assert!(detect_versions(&root).is_err());
        assert!(require_install(&fake, false).is_err());
        assert!(resolve_version_dir(Some(&fake)).unwrap().1.is_empty());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    #[ignore = "只读验证本机登记的受支持版本和互联服务程序签名"]
    fn registered_install_identity() {
        let (dir, _) = resolve_version_dir(None).unwrap();
        require_install(&dir, true).unwrap();
    }
}
