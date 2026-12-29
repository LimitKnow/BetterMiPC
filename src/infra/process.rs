//! 小米电脑管家 6.0 目录自动探测与进程安全管理。

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_INSTALL_ROOT: &str = r"C:\Program Files\MI\XiaomiPCManager";

use super::backup;
use anyhow::bail;
#[cfg(windows)]
mod identity;

pub const VERSION_60039: &str = "6.0.0.39";
pub const VERSION_60230: &str = "6.0.2.30";
pub const VERSION_60247: &str = "6.0.2.47";
pub const SUPPORTED_VERSIONS: [&str; 3] = [VERSION_60039, VERSION_60230, VERSION_60247];

/// 绝对禁止终止的核心互联与系统宿主进程（即使被误传入 names 也一律跳过）。
pub const NEVER_KILL_PROCESSES: &[&str] = &[
    "XiaomiHost.exe",
    "XiaomiClipboard.exe",
    "MiScreenShare.exe",
    "micont_service.exe",
    "XiaomiService.exe",
    "MiDeviceService.exe",
    "MiService.exe",
];

pub fn is_never_kill_process(name: &str) -> bool {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    NEVER_KILL_PROCESSES.iter().any(|protected| {
        let p_stem = Path::new(protected)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(protected);
        name.eq_ignore_ascii_case(protected) || stem.eq_ignore_ascii_case(p_stem)
    })
}

pub fn is_supported_version(version: &str) -> bool {
    SUPPORTED_VERSIONS.contains(&version)
}

/// 返回所有严格早于 `version` 的受支持旧版本（按版本从旧到新）。
pub fn older_supported_versions(version: &str) -> Vec<&'static str> {
    let Some(cur) = parse_version(version) else {
        return Vec::new();
    };
    SUPPORTED_VERSIONS
        .iter()
        .copied()
        .filter(|v| parse_version(v).is_some_and(|n| n < cur))
        .collect()
}

pub fn is_upgrade_pair(from: &str, to: &str) -> bool {
    is_supported_version(from)
        && is_supported_version(to)
        && parse_version(from) < parse_version(to)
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

pub(crate) fn verify_ai_service_publisher(p: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        identity::verify_ai_service_binary_publisher(p)
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        bail!("需要在 Windows 上确认 AIService 发布者签名")
    }
}

pub(crate) fn file_version(p: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        identity::version(p)
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        bail!("需要在 Windows 上读取文件版本")
    }
}

pub(crate) fn registered_ai_service_install() -> Option<(PathBuf, Option<String>)> {
    #[cfg(windows)]
    {
        identity::registered_ai_service_install()
    }
    #[cfg(not(windows))]
    {
        None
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
/// 绝不终止核心受保护进程（`NEVER_KILL_PROCESSES`）或目录外进程，并携带 `SYNCHRONIZE` 权限等待退出并复检。
#[cfg(windows)]
pub fn terminate_in_dir(dir: &Path, names: &[&str]) -> Result<Vec<String>> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INVALID_PARAMETER, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
    const STILL_ACTIVE: u32 = 259;

    let allowed_names: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| !is_never_kill_process(name))
        .collect();
    if allowed_names.is_empty() || !dir.is_dir() {
        return Ok(Vec::new());
    }
    let base = fs::canonicalize(dir)?;
    let candidates = matching_processes_in_dir(&base, &allowed_names);
    let self_pid = std::process::id();
    let mut terminated = std::collections::BTreeSet::new();

    for (pid, _) in candidates {
        if pid == self_pid {
            continue;
        }
        let handle = unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE_ACCESS,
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
            if !canon.starts_with(&base) || !matches_exe_name(&canon, &allowed_names) {
                return Ok(None);
            }
            let exe_name = canon
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            if is_never_kill_process(&exe_name) {
                return Ok(None);
            }
            if unsafe { TerminateProcess(handle, 1) } == 0 {
                let err = std::io::Error::last_os_error();
                if unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0 {
                    return Ok(None);
                }
                return Err(err).with_context(|| format!("结束进程 {exe_name} (PID={pid}) 失败"));
            }
            let wait = unsafe { WaitForSingleObject(handle, 5000) };
            match wait {
                WAIT_OBJECT_0 => {
                    let mut code: u32 = 0;
                    if unsafe { GetExitCodeProcess(handle, &mut code) } != 0 && code == STILL_ACTIVE
                    {
                        bail!(
                            "结束进程 {exe_name} (PID={pid}) 后退出码仍为 STILL_ACTIVE，句柄可能尚未释放"
                        );
                    }
                }
                WAIT_TIMEOUT => {
                    bail!("结束进程 {exe_name} (PID={pid}) 超时（5 秒内未退出），句柄可能尚未释放");
                }
                WAIT_FAILED => {
                    let err = std::io::Error::last_os_error();
                    return Err(err)
                        .with_context(|| format!("等待进程 {exe_name} (PID={pid}) 退出失败"));
                }
                other => {
                    bail!("等待进程 {exe_name} (PID={pid}) 退出返回异常状态 (0x{other:x})");
                }
            }
            Ok(Some(exe_name))
        })();

        unsafe {
            let _ = CloseHandle(handle);
        }
        if let Some(exe_name) = res? {
            terminated.insert(exe_name);
        }
    }

    // 终止后复检目标目录内是否仍有同名驻留进程存活（防止被立即拉起或内核句柄尚未释放）。
    let mut still_running = Vec::new();
    for attempt in 0..5 {
        let remaining: std::collections::BTreeSet<String> =
            matching_processes_in_dir(&base, &allowed_names)
                .into_iter()
                .filter(|(pid, exe)| *pid != self_pid && !is_never_kill_process(exe))
                .map(|(_, exe)| exe)
                .collect();
        if remaining.is_empty() {
            still_running.clear();
            break;
        }
        still_running = remaining.into_iter().collect();
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    }
    if !still_running.is_empty() {
        bail!(
            "已发出结束请求，但目标目录内以下进程仍在运行（可能被立即拉起或挂起）：{}",
            still_running.join(", ")
        );
    }

    if !terminated.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(200));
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
        for version in ["6.0.0.39", "6.0.2.30", "6.0.2.47"] {
            assert!(is_supported_version(version));
        }
        for version in [
            "6.0.2.29",
            "6.0.2.31",
            "6.0.2.46",
            "6.0.2.48",
            "06.0.2.30",
            "6.0.2.030",
            "6.0.2.30 ",
            "06.0.2.47",
            "6.0.2.047",
            "6.0.2.47 ",
            "6.0.0.40",
            "6.0",
            "",
        ] {
            assert!(!is_supported_version(version), "{version}");
        }
        assert!(parse_version("6.0.2.31").is_some());
        assert!(older_supported_versions("6.0.0.39").is_empty());
        assert_eq!(older_supported_versions("6.0.2.30"), vec!["6.0.0.39"]);
        assert_eq!(
            older_supported_versions("6.0.2.47"),
            vec!["6.0.0.39", "6.0.2.30"]
        );
        assert!(is_upgrade_pair("6.0.0.39", "6.0.2.30"));
        assert!(is_upgrade_pair("6.0.0.39", "6.0.2.47"));
        assert!(is_upgrade_pair("6.0.2.30", "6.0.2.47"));
        assert!(!is_upgrade_pair("6.0.2.47", "6.0.2.30"));
        assert!(!is_upgrade_pair("6.0.2.30", "6.0.2.30"));
        assert!(!is_upgrade_pair("6.0.2.47", "6.0.2.48"));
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

    #[cfg(windows)]
    #[test]
    fn _sleep_helper_for_process_tests() {
        if std::env::var_os("BETTERMIPC_TEST_SLEEP_CHILD").is_none() {
            return;
        }
        use std::io::Write;
        println!("READY");
        let _ = std::io::stdout().flush();
        std::thread::sleep(std::time::Duration::from_secs(30));
    }

    #[cfg(windows)]
    #[test]
    fn terminate_in_dir_waits_with_synchronize_re_verifies_and_respects_guards() {
        use std::io::{BufRead, BufReader};
        use std::process::{Child, Command, Stdio};

        struct ChildGuard(Option<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        fn spawn_helper(exe: &Path) -> ChildGuard {
            let mut child = Command::new(exe)
                .args([
                    "--exact",
                    "infra::process::tests::_sleep_helper_for_process_tests",
                    "--nocapture",
                ])
                .env("BETTERMIPC_TEST_SLEEP_CHILD", "1")
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("拉起测试子进程失败");
            let stdout = child.stdout.take().unwrap();
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0, "测试子进程在就绪前意外退出");
                if line.trim() == "READY" {
                    break;
                }
            }
            ChildGuard(Some(child))
        }

        let root =
            std::env::temp_dir().join(format!("bettermipc_proc_term_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let target_dir = root.join("6.0.2.47");
        let outside_dir = root.join("other");
        fs::create_dir_all(&target_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let self_exe = std::env::current_exe().unwrap();
        let target_killable = target_dir.join("XiaomiPcHost.exe");
        let target_protected = target_dir.join("XiaomiHost.exe");
        let outside_killable = outside_dir.join("XiaomiPcHost.exe");
        fs::copy(&self_exe, &target_killable).unwrap();
        fs::copy(&self_exe, &target_protected).unwrap();
        fs::copy(&self_exe, &outside_killable).unwrap();

        let mut g_target = spawn_helper(&target_killable);
        let mut g_protected = spawn_helper(&target_protected);
        let mut g_outside = spawn_helper(&outside_killable);

        assert_eq!(
            list_running_in_dir(&target_dir, &["XiaomiPcHost.exe"]).unwrap(),
            vec!["XiaomiPcHost.exe".to_string()]
        );

        let killed = terminate_in_dir(&target_dir, &["XiaomiPcHost.exe", "XiaomiHost.exe"])
            .expect("带 SYNCHRONIZE 权限的 terminate_in_dir 应成功等待并复检退出");
        assert_eq!(killed, vec!["XiaomiPcHost.exe".to_string()]);
        assert!(
            list_running_in_dir(&target_dir, &["XiaomiPcHost.exe"])
                .unwrap()
                .is_empty(),
            "目标目录内 XiaomiPcHost.exe 必须已彻底退出"
        );
        assert!(
            g_target.0.as_mut().unwrap().try_wait().unwrap().is_some(),
            "terminate_in_dir 返回前应已等待目标进程退出"
        );
        assert!(
            g_protected
                .0
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none(),
            "受保护核心进程 XiaomiHost.exe 绝不可被终止"
        );
        assert!(
            g_outside.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "目标目录外的同名进程绝不可被终止"
        );

        drop(g_target);
        drop(g_protected);
        drop(g_outside);
        let _ = fs::remove_dir_all(&root);
    }
}
