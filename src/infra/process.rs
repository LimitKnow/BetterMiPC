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

/// 独立安装于版本目录之外的外部核心可执行文件名（即使在 kill-all 模式下也绝不终止）。
const EXTERNAL_CORE_EXE_NAMES: &[&str] = &["MiService.exe", "MiDeviceService.exe"];

pub(crate) fn is_external_core_exe(name: &str) -> bool {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    EXTERNAL_CORE_EXE_NAMES.iter().any(|protected| {
        let p_stem = Path::new(protected)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(protected);
        name.eq_ignore_ascii_case(protected) || stem.eq_ignore_ascii_case(p_stem)
    })
}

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

pub(crate) fn check_path_no_reparse_dir(p: &Path) -> Result<()> {
    check_path(p)
}

/// 逐级不区分大小写检查 `candidate` 是否严格位于 `base` 目录子树内（绝不把 `6.0.2.30_other` 误判为 `6.0.2.30`，也不接受相等路径）。
pub(crate) fn path_is_strictly_under_ci(candidate: &Path, base: &Path) -> bool {
    use std::path::Component;
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
        || base.components().any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let base_comps: Vec<String> = base
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let cand_comps: Vec<String> = candidate
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    !base_comps.is_empty()
        && cand_comps.len() > base_comps.len()
        && cand_comps[..base_comps.len()] == base_comps[..]
}

pub(crate) fn rel_path_under_ci(candidate: &Path, base: &Path) -> Option<String> {
    if !path_is_strictly_under_ci(candidate, base) {
        return None;
    }
    let base_len = base.components().count();
    let rel: Vec<String> = candidate
        .components()
        .skip(base_len)
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    (!rel.is_empty()).then(|| rel.join("\\"))
}

/// 核验 `raw_path` 规范化后为常规文件且严格位于 `canon_base` 子树内，且 `raw_path` 与规范路径各祖先均不含符号链接/NTFS 重解析点。
pub(crate) fn verify_path_strictly_in_dir_no_reparse(
    raw_path: &Path,
    canon_base: &Path,
) -> Option<PathBuf> {
    let canon = fs::canonicalize(raw_path).ok()?;
    if !path_is_strictly_under_ci(&canon, canon_base) {
        return None;
    }
    for part in raw_path.ancestors().filter(|x| x.parent().is_some()) {
        backup::ensure_no_reparse_point(part).ok()?;
    }
    for part in canon.ancestors().filter(|x| x.parent().is_some()) {
        backup::ensure_no_reparse_point(part).ok()?;
    }
    if !fs::symlink_metadata(&canon).ok()?.is_file() {
        return None;
    }
    Some(canon)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub create_time_100ns: Option<u64>,
    pub exe_name: String,
    pub rel_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminatedProcess {
    pub pid: u32,
    pub exe_name: String,
    pub rel_path: String,
}

/// 在 `terminate_all_in_dir_excluding` 中需要排除的受保护服务进程（例如 SCM 因外部活动依赖跳过或停止失败的服务进程），
/// 防止后续全扫无差别强杀而绕过 SCM 保护。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TerminateExclusions {
    pub excluded_pids: std::collections::BTreeSet<u32>,
    /// `(canonical_binary_path, reason_label)`
    pub excluded_canon_binaries: Vec<(PathBuf, String)>,
}

impl TerminateExclusions {
    pub fn is_empty(&self) -> bool {
        self.excluded_pids.is_empty() && self.excluded_canon_binaries.is_empty()
    }

    pub fn match_reason(&self, pid: u32, canon_image: &Path) -> Option<String> {
        let cand_lower = canon_image.to_string_lossy().to_ascii_lowercase();
        for (bin, reason) in &self.excluded_canon_binaries {
            if bin.to_string_lossy().to_ascii_lowercase() == cand_lower {
                return Some(reason.clone());
            }
        }
        if self.excluded_pids.contains(&pid) {
            return Some(format!(
                "PID={pid} 属于已识别或受保护的 SCM 服务进程，禁止直接强杀"
            ));
        }
        None
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TerminateExactReport {
    pub terminated_pids: Vec<u32>,
    pub skipped_protected: Vec<String>,
    pub errors: Vec<String>,
    pub still_running_pids: Vec<u32>,
}

impl TerminateExactReport {
    pub fn is_fully_stopped(&self) -> bool {
        self.skipped_protected.is_empty()
            && self.errors.is_empty()
            && self.still_running_pids.is_empty()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TerminateAllReport {
    pub terminated: Vec<TerminatedProcess>,
    pub respawned_exes: Vec<String>,
    pub remaining: Vec<String>,
    pub skipped_protected: Vec<String>,
    pub errors: Vec<String>,
}

impl TerminateAllReport {
    pub fn terminated_unique_names(&self) -> Vec<String> {
        let set: std::collections::BTreeSet<String> =
            self.terminated.iter().map(|p| p.exe_name.clone()).collect();
        set.into_iter().collect()
    }

    pub fn is_respawned(&self, exe_name: &str) -> bool {
        self.respawned_exes
            .iter()
            .any(|n| n.eq_ignore_ascii_case(exe_name))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLockHolder {
    pub pid: u32,
    pub app_name: String,
    pub service_name: Option<String>,
    pub image_path: Option<PathBuf>,
    pub inside_target_dir: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockHolderDiagnostics {
    Found(Vec<FileLockHolder>),
    NoneReported,
    Unavailable(String),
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
mod win32_proc {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, HANDLE, WAIT_FAILED,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    const STATUS_SUCCESS: i32 = 0;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
    const SYSTEM_PROCESS_ID_INFORMATION_CLASS: u32 = 88;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_MORE_DATA: u32 = 234;
    const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
    const STILL_ACTIVE: u32 = 259;
    const CCH_RM_MAX_APP_NAME: usize = 255;
    const CCH_RM_MAX_SVC_NAME: usize = 63;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    impl FileTime {
        pub(super) fn to_u64(self) -> u64 {
            (u64::from(self.high_date_time) << 32) | u64::from(self.low_date_time)
        }
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        #[cfg(target_pointer_width = "64")]
        _pad: u32,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct SystemProcessInformation {
        next_entry_offset: u32,
        number_of_threads: u32,
        working_set_private_size: i64,
        hard_fault_count: u32,
        number_of_threads_high_watermark: u32,
        cycle_time: u64,
        create_time: i64,
        user_time: i64,
        kernel_time: i64,
        image_name: UnicodeString,
        base_priority: i32,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
        handle_count: u32,
        session_id: u32,
        unique_process_key: usize,
        peak_virtual_size: usize,
        virtual_size: usize,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_page_count: usize,
        read_operation_count: i64,
        write_operation_count: i64,
        other_operation_count: i64,
        read_transfer_count: i64,
        write_transfer_count: i64,
        other_transfer_count: i64,
    }

    #[repr(C)]
    struct SystemProcessIdInformation {
        process_id: usize,
        image_name: UnicodeString,
    }

    type NtQuerySystemInformationFn = unsafe extern "system" fn(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct RmUniqueProcess {
        dw_process_id: u32,
        process_start_time: FileTime,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmProcessInfo {
        process: RmUniqueProcess,
        str_app_name: [u16; CCH_RM_MAX_APP_NAME + 1],
        str_service_short_name: [u16; CCH_RM_MAX_SVC_NAME + 1],
        application_type: u32,
        app_status: u32,
        ts_session_id: u32,
        b_restartable: i32,
    }

    type RmStartSessionFn = unsafe extern "system" fn(
        p_session_handle: *mut u32,
        dw_session_flags: u32,
        str_session_key: *mut u16,
    ) -> u32;
    type RmRegisterResourcesFn = unsafe extern "system" fn(
        dw_session_handle: u32,
        n_files: u32,
        rgs_file_names: *const *const u16,
        n_applications: u32,
        rg_applications: *const c_void,
        n_services: u32,
        rgs_service_names: *const *const u16,
    ) -> u32;
    type RmGetListFn = unsafe extern "system" fn(
        dw_session_handle: u32,
        pn_proc_info_needed: *mut u32,
        pn_proc_info: *mut u32,
        rg_affected_apps: *mut RmProcessInfo,
        lpdw_reboot_reasons: *mut u32,
    ) -> u32;
    type RmEndSessionFn = unsafe extern "system" fn(dw_session_handle: u32) -> u32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetProcessTimes(
            h_process: HANDLE,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn QueryDosDeviceW(
            lp_device_name: *const u16,
            lp_target_path: *mut u16,
            ucch_max: u32,
        ) -> u32;
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
        fn K32EnumProcesses(lpid_process: *mut u32, cb: u32, lpcb_needed: *mut u32) -> i32;
        fn GetLastError() -> u32;
    }

    struct SafeHandle(HANDLE);
    impl Drop for SafeHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = ptr::null_mut();
            }
        }
    }

    struct LoadedLibrary(*mut c_void);
    impl Drop for LoadedLibrary {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
                self.0 = ptr::null_mut();
            }
        }
    }

    fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn load_nt_query_system_information() -> Option<NtQuerySystemInformationFn> {
        let wide = to_wide_null(std::ffi::OsStr::new("ntdll.dll"));
        let hmod = unsafe { GetModuleHandleW(wide.as_ptr()) };
        if hmod.is_null() {
            return None;
        }
        let proc = unsafe { GetProcAddress(hmod, c"NtQuerySystemInformation".as_ptr().cast()) };
        if proc.is_null() {
            return None;
        }
        Some(unsafe { std::mem::transmute::<*mut c_void, NtQuerySystemInformationFn>(proc) })
    }

    fn build_dos_device_map() -> Vec<(String, String)> {
        let mut entries = Vec::new();
        let mut buf = vec![0u16; 512];
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let wide = to_wide_null(std::ffi::OsStr::new(&drive));
            let len = unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if len > 0 {
                let end = buf[..len as usize]
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(len as usize);
                let target = String::from_utf16_lossy(&buf[..end]);
                if !target.is_empty() {
                    entries.push((target.trim_end_matches('\\').to_string(), drive));
                }
            }
        }
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.0.len()));
        entries
    }

    fn nt_device_path_to_dos(nt_path: &str, device_map: &[(String, String)]) -> PathBuf {
        let lower = nt_path.to_ascii_lowercase();
        for (dev, drive) in device_map {
            let dev_lower = dev.to_ascii_lowercase();
            if lower.starts_with(&dev_lower) {
                let rest = &nt_path[dev.len()..];
                if rest.is_empty() || rest.starts_with('\\') {
                    return PathBuf::from(format!("{drive}{rest}"));
                }
            }
        }
        PathBuf::from(nt_path)
    }

    pub(super) fn query_image_path_on_handle(handle: HANDLE) -> Option<PathBuf> {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        if ok != 0 && len > 0 {
            return Some(PathBuf::from(String::from_utf16_lossy(
                &buf[..len as usize],
            )));
        }
        if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(4096, 0);
            len = buf.len() as u32;
            let ok2 = unsafe {
                QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
            };
            if ok2 != 0 && len > 0 {
                return Some(PathBuf::from(String::from_utf16_lossy(
                    &buf[..len as usize],
                )));
            }
        }
        None
    }

    fn query_image_path_via_nt_pid(
        nt_query: NtQuerySystemInformationFn,
        pid: u32,
        device_map: &[(String, String)],
    ) -> Option<PathBuf> {
        let mut utf16 = vec![0u16; 512];
        for _ in 0..3 {
            let mut info = SystemProcessIdInformation {
                process_id: pid as usize,
                image_name: UnicodeString {
                    length: 0,
                    maximum_length: (utf16.len() * 2) as u16,
                    #[cfg(target_pointer_width = "64")]
                    _pad: 0,
                    buffer: utf16.as_mut_ptr(),
                },
            };
            let status = unsafe {
                nt_query(
                    SYSTEM_PROCESS_ID_INFORMATION_CLASS,
                    (&mut info as *mut SystemProcessIdInformation).cast(),
                    size_of::<SystemProcessIdInformation>() as u32,
                    ptr::null_mut(),
                )
            };
            if status == STATUS_SUCCESS {
                let units = (info.image_name.length as usize) / 2;
                if units == 0 || units > utf16.len() {
                    return None;
                }
                let nt_str = String::from_utf16_lossy(&utf16[..units]);
                return Some(nt_device_path_to_dos(&nt_str, device_map));
            }
            if status == STATUS_INFO_LENGTH_MISMATCH {
                let needed_units = (info.image_name.maximum_length as usize) / 2 + 16;
                if needed_units > 16_384 {
                    return None;
                }
                utf16.resize(needed_units, 0);
                continue;
            }
            return None;
        }
        None
    }

    pub(super) fn query_create_time_and_alive_on_handle(handle: HANDLE) -> Option<(u64, bool)> {
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } == 0
        {
            return None;
        }
        Some((creation.to_u64(), exit.to_u64() == 0))
    }

    pub(super) fn snapshot_pids_with_meta() -> Vec<(u32, u32, Option<u64>)> {
        if let Some(nt_query) = load_nt_query_system_information() {
            let mut cap_u64 = 32_768usize;
            let max_u64 = 8 * 1024 * 1024usize;
            let mut buf: Vec<u64> = vec![0u64; cap_u64];
            let mut ret_len: u32 = 0;

            for _ in 0..8 {
                let byte_len = (buf.len() * size_of::<u64>()) as u32;
                let status = unsafe {
                    nt_query(
                        SYSTEM_PROCESS_INFORMATION_CLASS,
                        buf.as_mut_ptr().cast(),
                        byte_len,
                        &mut ret_len,
                    )
                };
                if status == STATUS_SUCCESS {
                    let valid_bytes =
                        if ret_len > 0 && (ret_len as usize) <= buf.len() * size_of::<u64>() {
                            ret_len as usize
                        } else {
                            buf.len() * size_of::<u64>()
                        };
                    let base = buf.as_ptr().cast::<u8>();
                    let mut offset = 0usize;
                    let mut rows = Vec::new();
                    let struct_size = size_of::<SystemProcessInformation>();
                    for _ in 0..65_536 {
                        if offset.saturating_add(struct_size) > valid_bytes {
                            break;
                        }
                        let spi = unsafe { &*base.add(offset).cast::<SystemProcessInformation>() };
                        let pid = spi.unique_process_id as u32;
                        if pid > 4 {
                            let ct = (spi.create_time > 0).then_some(spi.create_time as u64);
                            rows.push((pid, spi.inherited_from_unique_process_id as u32, ct));
                        }
                        if spi.next_entry_offset == 0 {
                            break;
                        }
                        let next = offset.saturating_add(spi.next_entry_offset as usize);
                        if next <= offset || next >= valid_bytes {
                            break;
                        }
                        offset = next;
                    }
                    return rows;
                }
                if status == STATUS_INFO_LENGTH_MISMATCH {
                    let needed_u64 = ((ret_len as usize) / size_of::<u64>())
                        .saturating_add(16_384)
                        .max(cap_u64.saturating_mul(2));
                    if needed_u64 > max_u64 {
                        break;
                    }
                    cap_u64 = needed_u64;
                    buf.resize(cap_u64, 0);
                    continue;
                }
                break;
            }
        }

        // 回退到 K32EnumProcesses
        let mut pids = vec![0u32; 4096];
        let mut bytes_returned = 0u32;
        if unsafe {
            K32EnumProcesses(
                pids.as_mut_ptr(),
                (pids.len() * size_of::<u32>()) as u32,
                &mut bytes_returned,
            )
        } != 0
        {
            let count = (bytes_returned as usize) / size_of::<u32>();
            return pids[..count]
                .iter()
                .copied()
                .filter(|&pid| pid > 4)
                .map(|pid| (pid, 0, None))
                .collect();
        }
        Vec::new()
    }

    /// 枚举真实规范路径严格位于 `canon_base` 子树内（不含重解析点）的全部活动进程。
    pub(super) fn list_all_entries_in_canon_dir(canon_base: &Path) -> Vec<RunningProcessEntry> {
        let rows = snapshot_pids_with_meta();
        let nt_query = load_nt_query_system_information();
        let mut device_map: Option<Vec<(String, String)>> = None;
        let self_pid = std::process::id();
        let mut entries = Vec::new();

        for (pid, parent_pid, create_time) in rows {
            if pid == self_pid {
                continue;
            }
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            let (raw_path_opt, verified_ct) = if !handle.is_null() {
                let _guard = SafeHandle(handle);
                let ct_alive = query_create_time_and_alive_on_handle(handle);
                if let Some((ct, alive)) = ct_alive {
                    if !alive {
                        continue;
                    }
                    if let Some(expected_ct) = create_time
                        && ct != expected_ct
                    {
                        continue;
                    }
                    (query_image_path_on_handle(handle), Some(ct))
                } else {
                    (query_image_path_on_handle(handle), create_time)
                }
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_ACCESS_DENIED
                    && let Some(nq) = nt_query
                {
                    let map = device_map.get_or_insert_with(build_dos_device_map);
                    (query_image_path_via_nt_pid(nq, pid, map), create_time)
                } else {
                    continue;
                }
            };

            let Some(raw_path) = raw_path_opt else {
                continue;
            };
            let Some(canon) = verify_path_strictly_in_dir_no_reparse(&raw_path, canon_base) else {
                continue;
            };
            let Some(exe_name) = canon.file_name().and_then(|n| n.to_str()).map(String::from)
            else {
                continue;
            };
            if is_external_core_exe(&exe_name) {
                continue;
            }
            let rel_path =
                rel_path_under_ci(&canon, canon_base).unwrap_or_else(|| exe_name.clone());
            entries.push(RunningProcessEntry {
                pid,
                parent_pid,
                create_time_100ns: verified_ct,
                exe_name,
                rel_path,
            });
        }
        entries
    }

    pub(super) enum TerminateTargetFilter<'a> {
        AnyInDir,
        ExeNames(&'a [&'a str]),
        /// 仅匹配相对于版本根目录的精确相对路径（如根目录 `"OSDUtility.exe"`），绝不误杀子目录同名进程。
        ExactRelPath(&'a str),
    }

    /// 打开单一进程句柄，并在同一句柄上复查创建时间（防 PID 复用）、真实镜像路径、无重解析点、排除清单与目录子树边界后再执行终止并等待退出。
    pub(super) fn terminate_verified_pid(
        pid: u32,
        expected_create_time: Option<u64>,
        canon_base: &Path,
        target_filter: TerminateTargetFilter<'_>,
        respect_never_kill: bool,
        exclusions: Option<&TerminateExclusions>,
    ) -> Result<VerifiedTerminateOutcome> {
        if pid == std::process::id() || pid <= 4 {
            return Ok(VerifiedTerminateOutcome::NotTarget);
        }
        if let Some(excl) = exclusions
            && excl.excluded_pids.contains(&pid)
        {
            return Ok(VerifiedTerminateOutcome::SkippedProtected(format!(
                "PID={pid} 属于已识别或受保护的 SCM 服务进程，已跳过且禁止直接强杀"
            )));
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
                return Ok(VerifiedTerminateOutcome::NotTarget);
            }
            return Err(err).with_context(|| format!("打开目标进程 (PID={pid}) 失败"));
        }
        let _guard = SafeHandle(handle);

        // 1. 同一句柄复查存活与创建时间，防止枚举到终止之间发生 PID 复用。
        if let Some((actual_ct, alive)) = query_create_time_and_alive_on_handle(handle) {
            if !alive {
                return Ok(VerifiedTerminateOutcome::NotTarget);
            }
            if let Some(expected_ct) = expected_create_time
                && actual_ct != expected_ct
            {
                return Ok(VerifiedTerminateOutcome::NotTarget);
            }
        } else if expected_create_time.is_some() {
            return Ok(VerifiedTerminateOutcome::NotTarget);
        }

        // 2. 同一句柄复查真实镜像路径并拒绝符号链接/重解析点与目录外路径。
        let Some(image_path) = query_image_path_on_handle(handle) else {
            return Ok(VerifiedTerminateOutcome::NotTarget);
        };
        let Some(canon) = verify_path_strictly_in_dir_no_reparse(&image_path, canon_base) else {
            return Ok(VerifiedTerminateOutcome::NotTarget);
        };
        let exe_name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        if exe_name.is_empty() || is_external_core_exe(&exe_name) {
            return Ok(VerifiedTerminateOutcome::NotTarget);
        }
        if respect_never_kill && is_never_kill_process(&exe_name) {
            return Ok(VerifiedTerminateOutcome::NotTarget);
        }
        let Some(rel_path) = rel_path_under_ci(&canon, canon_base) else {
            return Ok(VerifiedTerminateOutcome::NotTarget);
        };
        match target_filter {
            TerminateTargetFilter::AnyInDir => {}
            TerminateTargetFilter::ExeNames(names) => {
                if !matches_exe_name(&canon, names) {
                    return Ok(VerifiedTerminateOutcome::NotTarget);
                }
            }
            TerminateTargetFilter::ExactRelPath(expected_rel) => {
                if !rel_path.eq_ignore_ascii_case(expected_rel) {
                    return Ok(VerifiedTerminateOutcome::NotTarget);
                }
            }
        }
        if let Some(excl) = exclusions
            && let Some(reason) = excl.match_reason(pid, &canon)
        {
            return Ok(VerifiedTerminateOutcome::SkippedProtected(format!(
                "{exe_name} (PID={pid})：{reason}"
            )));
        }

        // 3. 仅在同一已验证句柄上执行 TerminateProcess 并用 SYNCHRONIZE 等待彻底退出。
        if unsafe { TerminateProcess(handle, 1) } == 0 {
            let err = std::io::Error::last_os_error();
            if unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0 {
                return Ok(VerifiedTerminateOutcome::NotTarget);
            }
            return Err(err).with_context(|| format!("结束进程 {exe_name} (PID={pid}) 失败"));
        }
        let wait = unsafe { WaitForSingleObject(handle, 5000) };
        match wait {
            WAIT_OBJECT_0 => {
                let mut code: u32 = 0;
                if unsafe { GetExitCodeProcess(handle, &mut code) } != 0 && code == STILL_ACTIVE {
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
        Ok(VerifiedTerminateOutcome::Terminated(TerminatedProcess {
            pid,
            exe_name,
            rel_path,
        }))
    }

    pub(super) enum VerifiedTerminateOutcome {
        Terminated(TerminatedProcess),
        SkippedProtected(String),
        NotTarget,
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len]).trim().to_string()
    }

    fn query_pid_image_readonly(
        pid: u32,
        nt_query: Option<NtQuerySystemInformationFn>,
        device_map: &mut Option<Vec<(String, String)>>,
    ) -> Option<PathBuf> {
        if pid <= 4 {
            return None;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !handle.is_null() {
            let _guard = SafeHandle(handle);
            if let Some(p) = query_image_path_on_handle(handle) {
                return Some(p);
            }
        } else if unsafe { GetLastError() } == ERROR_ACCESS_DENIED
            && let Some(nq) = nt_query
        {
            let map = device_map.get_or_insert_with(build_dos_device_map);
            return query_image_path_via_nt_pid(nq, pid, map);
        }
        None
    }

    /// 只读调用受信任 System32 下的 Windows Restart Manager (`rstrtmgr.dll`) 诊断真实文件占用进程。
    pub(super) fn query_file_lock_holders_os(
        paths: &[PathBuf],
        target_dir: Option<&Path>,
    ) -> LockHolderDiagnostics {
        let file_paths: Vec<PathBuf> = paths
            .iter()
            .filter(|p| {
                backup::ensure_no_reparse_point(p).is_ok()
                    && fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
            })
            .take(32)
            .cloned()
            .collect();
        if file_paths.is_empty() {
            return LockHolderDiagnostics::NoneReported;
        }

        let dll_path = match crate::patches::services::resolve_trusted_system32_rel("rstrtmgr.dll")
        {
            Ok(p) => p,
            Err(err) => {
                return LockHolderDiagnostics::Unavailable(format!(
                    "无法定位受信任的 rstrtmgr.dll: {err:#}"
                ));
            }
        };
        let dll_w = to_wide_null(dll_path.as_os_str());
        let hmod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if hmod.is_null() {
            return LockHolderDiagnostics::Unavailable(format!(
                "加载 rstrtmgr.dll 失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _lib = LoadedLibrary(hmod);

        macro_rules! load_sym {
            ($name:literal, $ty:ty) => {{
                let ptr = unsafe { GetProcAddress(hmod, concat!($name, "\0").as_ptr()) };
                if ptr.is_null() {
                    return LockHolderDiagnostics::Unavailable(format!(
                        "rstrtmgr.dll 缺少导出函数 {}",
                        $name
                    ));
                }
                unsafe { std::mem::transmute::<*mut c_void, $ty>(ptr) }
            }};
        }

        let rm_start = load_sym!("RmStartSession", RmStartSessionFn);
        let rm_register = load_sym!("RmRegisterResources", RmRegisterResourcesFn);
        let rm_get_list = load_sym!("RmGetList", RmGetListFn);
        let rm_end = load_sym!("RmEndSession", RmEndSessionFn);

        let mut session_handle: u32 = 0;
        let mut session_key = [0u16; 64];
        let start_rc = unsafe { rm_start(&mut session_handle, 0, session_key.as_mut_ptr()) };
        if start_rc != 0 {
            return LockHolderDiagnostics::Unavailable(format!(
                "RmStartSession 失败 (Win32 error {start_rc})"
            ));
        }
        struct RmSessionGuard {
            handle: u32,
            end_fn: RmEndSessionFn,
        }
        impl Drop for RmSessionGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = (self.end_fn)(self.handle);
                }
            }
        }
        let _session_guard = RmSessionGuard {
            handle: session_handle,
            end_fn: rm_end,
        };

        let wide_paths: Vec<Vec<u16>> = file_paths
            .iter()
            .map(|p| to_wide_null(p.as_os_str()))
            .collect();
        let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();
        let reg_rc = unsafe {
            rm_register(
                session_handle,
                ptrs.len() as u32,
                ptrs.as_ptr(),
                0,
                ptr::null(),
                0,
                ptr::null(),
            )
        };
        if reg_rc != 0 {
            return LockHolderDiagnostics::Unavailable(format!(
                "RmRegisterResources 失败 (Win32 error {reg_rc})"
            ));
        }

        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reboot_reasons: u32 = 0;
        let rc = unsafe {
            rm_get_list(
                session_handle,
                &mut needed,
                &mut count,
                ptr::null_mut(),
                &mut reboot_reasons,
            )
        };
        if rc == 0 && needed == 0 {
            return LockHolderDiagnostics::NoneReported;
        }
        if rc != ERROR_MORE_DATA && rc != 0 {
            return LockHolderDiagnostics::Unavailable(format!(
                "RmGetList 查询失败 (Win32 error {rc})"
            ));
        }

        let mut buf: Vec<RmProcessInfo> = vec![unsafe { std::mem::zeroed() }; needed as usize];
        count = buf.len() as u32;
        let rc2 = unsafe {
            rm_get_list(
                session_handle,
                &mut needed,
                &mut count,
                buf.as_mut_ptr(),
                &mut reboot_reasons,
            )
        };
        if rc2 != 0 && rc2 != ERROR_MORE_DATA {
            return LockHolderDiagnostics::Unavailable(format!(
                "RmGetList 读取明细失败 (Win32 error {rc2})"
            ));
        }

        let canon_target = target_dir.and_then(|d| fs::canonicalize(d).ok());
        let nt_query = load_nt_query_system_information();
        let mut device_map = None;
        let mut seen_pids = std::collections::BTreeSet::new();
        let mut holders = Vec::new();
        for info in &buf[..(count as usize).min(buf.len())] {
            let pid = info.process.dw_process_id;
            if pid == 0 || !seen_pids.insert(pid) {
                continue;
            }
            let app_name = utf16_z_to_string(&info.str_app_name);
            let service_name_str = utf16_z_to_string(&info.str_service_short_name);
            let service_name = (!service_name_str.is_empty()).then_some(service_name_str);
            let image_path = query_pid_image_readonly(pid, nt_query, &mut device_map);
            let inside_target_dir = match (&image_path, &canon_target) {
                (Some(img), Some(base)) => {
                    Some(verify_path_strictly_in_dir_no_reparse(img, base).is_some())
                }
                _ => None,
            };
            holders.push(FileLockHolder {
                pid,
                app_name,
                service_name,
                image_path,
                inside_target_dir,
            });
        }
        if holders.is_empty() {
            LockHolderDiagnostics::NoneReported
        } else {
            LockHolderDiagnostics::Found(holders)
        }
    }
}

#[cfg(windows)]
fn sort_entries_parents_first(entries: &mut [RunningProcessEntry]) {
    let pid_to_parent: std::collections::HashMap<u32, u32> =
        entries.iter().map(|e| (e.pid, e.parent_pid)).collect();
    let depth_of = |start_pid: u32| -> usize {
        let mut cur = start_pid;
        let mut depth = 0usize;
        let mut visited = std::collections::HashSet::new();
        while let Some(&ppid) = pid_to_parent.get(&cur) {
            if ppid == 0
                || ppid == cur
                || !pid_to_parent.contains_key(&ppid)
                || !visited.insert(ppid)
            {
                break;
            }
            depth += 1;
            cur = ppid;
        }
        depth
    };
    entries.sort_by(|a, b| {
        depth_of(a.pid)
            .cmp(&depth_of(b.pid))
            .then_with(|| {
                a.exe_name
                    .to_ascii_lowercase()
                    .cmp(&b.exe_name.to_ascii_lowercase())
            })
            .then_with(|| a.pid.cmp(&b.pid))
    });
}

/// 只读枚举目标目录子树内全部正在运行的进程条目（含原受保护互联/服务进程，不含目录外进程及重解析点）。
#[cfg(windows)]
pub fn list_all_running_entries_in_dir(dir: &Path) -> Result<Vec<RunningProcessEntry>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    check_path(dir)?;
    let canon_base = fs::canonicalize(dir)?;
    Ok(win32_proc::list_all_entries_in_canon_dir(&canon_base))
}

#[cfg(not(windows))]
pub fn list_all_running_entries_in_dir(_dir: &Path) -> Result<Vec<RunningProcessEntry>> {
    Ok(Vec::new())
}

/// 只读枚举目标目录子树内全部正在运行的进程文件名（去重且排序，包含旧保护名单进程如 `XiaomiHost.exe` 等）。
pub fn list_all_running_in_dir(dir: &Path) -> Result<Vec<String>> {
    let found: std::collections::BTreeSet<String> = list_all_running_entries_in_dir(dir)?
        .into_iter()
        .map(|e| e.exe_name)
        .collect();
    Ok(found.into_iter().collect())
}

/// 枚举目标目录内正在运行的指定进程文件名（去重且排序）。
#[cfg(windows)]
pub fn list_running_in_dir(dir: &Path, names: &[&str]) -> Result<Vec<String>> {
    if names.is_empty() || !dir.is_dir() {
        return Ok(Vec::new());
    }
    check_path(dir)?;
    let base = fs::canonicalize(dir)?;
    let found: std::collections::BTreeSet<String> =
        win32_proc::list_all_entries_in_canon_dir(&base)
            .into_iter()
            .filter(|e| matches_exe_name(Path::new(&e.exe_name), names))
            .map(|e| e.exe_name)
            .collect();
    Ok(found.into_iter().collect())
}

#[cfg(not(windows))]
pub fn list_running_in_dir(_dir: &Path, _names: &[&str]) -> Result<Vec<String>> {
    Ok(Vec::new())
}

/// 仅对已核验位于目标目录内的指定驻留进程执行终止（用于旧保护模式 `--kill-resident` / 仅结束非核心进程）。
/// 绝不终止核心受保护进程（`NEVER_KILL_PROCESSES`）或目录外/重解析点进程，并携带 `SYNCHRONIZE` 权限等待退出并复检。
#[cfg(windows)]
pub fn terminate_in_dir(dir: &Path, names: &[&str]) -> Result<Vec<String>> {
    let allowed_names: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| !is_never_kill_process(name))
        .collect();
    if allowed_names.is_empty() || !dir.is_dir() {
        return Ok(Vec::new());
    }
    check_path(dir)?;
    let base = fs::canonicalize(dir)?;
    let mut candidates: Vec<RunningProcessEntry> = win32_proc::list_all_entries_in_canon_dir(&base)
        .into_iter()
        .filter(|e| {
            !is_never_kill_process(&e.exe_name)
                && matches_exe_name(Path::new(&e.exe_name), &allowed_names)
        })
        .collect();
    sort_entries_parents_first(&mut candidates);
    let mut terminated = std::collections::BTreeSet::new();

    for entry in candidates {
        if let win32_proc::VerifiedTerminateOutcome::Terminated(killed) =
            win32_proc::terminate_verified_pid(
                entry.pid,
                entry.create_time_100ns,
                &base,
                win32_proc::TerminateTargetFilter::ExeNames(&allowed_names),
                true,
                None,
            )?
        {
            terminated.insert(killed.exe_name);
        }
    }

    // 终止后复检目标目录内是否仍有同名驻留进程存活（防止被立即拉起或内核句柄尚未释放）。
    let mut still_running = Vec::new();
    for attempt in 0..5 {
        let remaining: std::collections::BTreeSet<String> =
            win32_proc::list_all_entries_in_canon_dir(&base)
                .into_iter()
                .filter(|e| {
                    !is_never_kill_process(&e.exe_name)
                        && matches_exe_name(Path::new(&e.exe_name), &allowed_names)
                })
                .map(|e| e.exe_name)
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
        std::thread::sleep(std::time::Duration::from_millis(120));
    }

    Ok(terminated.into_iter().collect())
}

#[cfg(not(windows))]
pub fn terminate_in_dir(_dir: &Path, _names: &[&str]) -> Result<Vec<String>> {
    Ok(Vec::new())
}

/// 显式 `kill-all` 模式专用：终止真实规范路径严格位于已核验当前版本目录子树内的全部进程
/// （含 `XiaomiHost.exe`、托盘、插件、剪贴板、投屏、OSD 等；绝不按进程名全局杀，绝不触碰目录外进程、
/// 重解析点、系统进程、外部程序或独立 `MiService`/`MiDeviceService`）。
///
/// 采用父先子后顺序与有限快速重试以缩短到文件移动的间隔；对于 `defer_respawn_exes`（如 OSD B2 中由外部
/// `MiDeviceService` 每 200ms 重拉的 `OSDUtility.exe`），在确认其退出后立即重拉时停止空转并交由后续阶段处理。
pub fn terminate_all_in_dir(dir: &Path, defer_respawn_exes: &[&str]) -> Result<TerminateAllReport> {
    terminate_all_in_dir_excluding(dir, defer_respawn_exes, &TerminateExclusions::default())
}

/// 同 `terminate_all_in_dir`，但严格排除 `exclusions` 中记录的受保护服务进程（例如 SCM 因外部依赖跳过或停服失败的服务），
/// 防止后续全扫无差别强杀而绕过保护。
#[cfg(windows)]
pub fn terminate_all_in_dir_excluding(
    dir: &Path,
    defer_respawn_exes: &[&str],
    exclusions: &TerminateExclusions,
) -> Result<TerminateAllReport> {
    check_path(dir)?;
    let canon_base = fs::canonicalize(dir)?;
    let mut report = TerminateAllReport::default();
    let mut killed_pids: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut killed_exes_lower: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    let mut respawned_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut skipped_or_failed_pids: std::collections::BTreeSet<u32> =
        std::collections::BTreeSet::new();
    let mut skipped_notes: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    let sweep_delays_ms = [40u64, 60, 80];
    for round in 0..=sweep_delays_ms.len() {
        let mut entries = win32_proc::list_all_entries_in_canon_dir(&canon_base);
        entries.retain(|e| !skipped_or_failed_pids.contains(&e.pid));
        if entries.is_empty() {
            break;
        }

        // 记录任何此前已确认退出又在目录内出现新 PID 的自动重拉进程。
        for e in &entries {
            let lower = e.exe_name.to_ascii_lowercase();
            if killed_exes_lower.contains(&lower) && !killed_pids.contains(&e.pid) {
                respawned_set.insert(e.exe_name.clone());
            }
        }

        // 若本轮存活项全部属于已确认自动重拉的延后处理目标（如 OSD B2 的 OSDUtility.exe），
        // 立即结束重试以缩短从终止到移走 OSDLauncher.exe 的窗口。
        if round > 0
            && !defer_respawn_exes.is_empty()
            && entries.iter().all(|e| {
                matches_exe_name(Path::new(&e.exe_name), defer_respawn_exes)
                    && respawned_set
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(&e.exe_name))
            })
        {
            break;
        }

        sort_entries_parents_first(&mut entries);
        let mut any_killed_this_round = false;
        for entry in entries {
            // 对已经确认自动重拉的延后项不再在同一轮内反复无意义强杀，留给移走 launcher 后的精准终止。
            if round > 0
                && !defer_respawn_exes.is_empty()
                && matches_exe_name(Path::new(&entry.exe_name), defer_respawn_exes)
                && respawned_set
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&entry.exe_name))
            {
                continue;
            }
            match win32_proc::terminate_verified_pid(
                entry.pid,
                entry.create_time_100ns,
                &canon_base,
                win32_proc::TerminateTargetFilter::AnyInDir,
                false,
                Some(exclusions),
            ) {
                Ok(win32_proc::VerifiedTerminateOutcome::Terminated(killed)) => {
                    killed_pids.insert(killed.pid);
                    killed_exes_lower.insert(killed.exe_name.to_ascii_lowercase());
                    report.terminated.push(killed);
                    any_killed_this_round = true;
                }
                Ok(win32_proc::VerifiedTerminateOutcome::SkippedProtected(note)) => {
                    skipped_or_failed_pids.insert(entry.pid);
                    skipped_notes.insert(note);
                }
                Ok(win32_proc::VerifiedTerminateOutcome::NotTarget) => {}
                Err(err) => {
                    skipped_or_failed_pids.insert(entry.pid);
                    report.errors.push(format!("{err:#}"));
                }
            }
        }

        if let Some(&delay_ms) = sweep_delays_ms.get(round) {
            let mut quick_check = win32_proc::list_all_entries_in_canon_dir(&canon_base);
            quick_check.retain(|e| !skipped_or_failed_pids.contains(&e.pid));
            if quick_check.is_empty() {
                // 极短让步后复查一次是否有即时复活（不拖慢无复活场景）。
                if !any_killed_this_round {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                let mut after_wait = win32_proc::list_all_entries_in_canon_dir(&canon_base);
                after_wait.retain(|e| !skipped_or_failed_pids.contains(&e.pid));
                if after_wait.is_empty() {
                    break;
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
        }
    }

    let final_entries = win32_proc::list_all_entries_in_canon_dir(&canon_base);
    for e in &final_entries {
        if killed_exes_lower.contains(&e.exe_name.to_ascii_lowercase())
            && !killed_pids.contains(&e.pid)
        {
            respawned_set.insert(e.exe_name.clone());
        }
    }
    report.respawned_exes = respawned_set.into_iter().collect();
    report.skipped_protected = skipped_notes.into_iter().collect();
    let rem_set: std::collections::BTreeSet<String> =
        final_entries.into_iter().map(|e| e.exe_name).collect();
    report.remaining = rem_set.into_iter().collect();
    Ok(report)
}

#[cfg(not(windows))]
pub fn terminate_all_in_dir_excluding(
    _dir: &Path,
    _defer_respawn_exes: &[&str],
    _exclusions: &TerminateExclusions,
) -> Result<TerminateAllReport> {
    Ok(TerminateAllReport::default())
}

/// 仅终止真实规范路径严格等于 `<dir>\<rel_exe>`（如版本根目录 `OSDUtility.exe`）的进程，
/// 经同一句柄复核路径/创建时间/无重解析点与 SCM 排除集，并在有限重试后复检是否仍有残留运行实例。
/// 绝不误杀子目录同名进程，绝不绕过 `exclusions`。
#[cfg(windows)]
pub fn terminate_exact_rel_exe_in_dir_excluding(
    dir: &Path,
    rel_exe: &str,
    exclusions: &TerminateExclusions,
) -> Result<TerminateExactReport> {
    if !dir.is_dir() {
        return Ok(TerminateExactReport::default());
    }
    backup::ensure_safe_relative_path(rel_exe)?;
    let expected_rel = rel_exe.replace('/', "\\");
    let file_name = Path::new(&expected_rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if file_name.is_empty() || is_external_core_exe(file_name) {
        return Ok(TerminateExactReport::default());
    }
    check_path(dir)?;
    let canon_base = fs::canonicalize(dir)?;

    let mut report = TerminateExactReport::default();
    let mut skipped_or_failed_pids = std::collections::BTreeSet::new();
    let mut skipped_notes = std::collections::BTreeSet::new();

    let sweep_delays_ms = [40u64, 60, 90];
    for round in 0..=sweep_delays_ms.len() {
        let mut entries: Vec<RunningProcessEntry> =
            win32_proc::list_all_entries_in_canon_dir(&canon_base)
                .into_iter()
                .filter(|e| {
                    e.rel_path.eq_ignore_ascii_case(&expected_rel)
                        && !skipped_or_failed_pids.contains(&e.pid)
                })
                .collect();
        if entries.is_empty() {
            break;
        }
        sort_entries_parents_first(&mut entries);
        let mut killed_this_round = false;
        for entry in entries {
            match win32_proc::terminate_verified_pid(
                entry.pid,
                entry.create_time_100ns,
                &canon_base,
                win32_proc::TerminateTargetFilter::ExactRelPath(&expected_rel),
                false,
                Some(exclusions),
            ) {
                Ok(win32_proc::VerifiedTerminateOutcome::Terminated(done)) => {
                    report.terminated_pids.push(done.pid);
                    killed_this_round = true;
                }
                Ok(win32_proc::VerifiedTerminateOutcome::SkippedProtected(note)) => {
                    skipped_or_failed_pids.insert(entry.pid);
                    skipped_notes.insert(note);
                }
                Ok(win32_proc::VerifiedTerminateOutcome::NotTarget) => {}
                Err(err) => {
                    skipped_or_failed_pids.insert(entry.pid);
                    report.errors.push(format!("{err:#}"));
                }
            }
        }

        if let Some(&delay_ms) = sweep_delays_ms.get(round) {
            let mut next_entries: Vec<RunningProcessEntry> =
                win32_proc::list_all_entries_in_canon_dir(&canon_base)
                    .into_iter()
                    .filter(|e| {
                        e.rel_path.eq_ignore_ascii_case(&expected_rel)
                            && !skipped_or_failed_pids.contains(&e.pid)
                    })
                    .collect();
            if next_entries.is_empty() {
                if !killed_this_round {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                next_entries = win32_proc::list_all_entries_in_canon_dir(&canon_base)
                    .into_iter()
                    .filter(|e| {
                        e.rel_path.eq_ignore_ascii_case(&expected_rel)
                            && !skipped_or_failed_pids.contains(&e.pid)
                    })
                    .collect();
                if next_entries.is_empty() {
                    break;
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
        }
    }

    report.skipped_protected = skipped_notes.into_iter().collect();
    report.still_running_pids = win32_proc::list_all_entries_in_canon_dir(&canon_base)
        .into_iter()
        .filter(|e| e.rel_path.eq_ignore_ascii_case(&expected_rel))
        .map(|e| e.pid)
        .collect();
    Ok(report)
}

#[cfg(not(windows))]
pub fn terminate_exact_rel_exe_in_dir_excluding(
    _dir: &Path,
    _rel_exe: &str,
    _exclusions: &TerminateExclusions,
) -> Result<TerminateExactReport> {
    Ok(TerminateExactReport::default())
}

/// 只读查询目标文件的真实占用进程（基于 Windows Restart Manager，绝不把目录运行名单当成占用者）。
#[cfg(windows)]
pub fn query_file_lock_holders(
    paths: &[PathBuf],
    target_dir: Option<&Path>,
) -> LockHolderDiagnostics {
    win32_proc::query_file_lock_holders_os(paths, target_dir)
}

#[cfg(not(windows))]
pub fn query_file_lock_holders(
    _paths: &[PathBuf],
    _target_dir: Option<&Path>,
) -> LockHolderDiagnostics {
    LockHolderDiagnostics::Unavailable("Restart Manager 仅支持 Windows".into())
}

/// 只向目标程序的可见主窗口请求关闭。WinForms NotifyIcon 还会创建隐藏顶层窗口，
/// 单独关闭它会让托盘图标消失，即使管家本身仍在运行。返回实际发出请求的窗口数。
#[cfg(windows)]
pub fn close_windows(dir: &Path, names: &[&str]) -> Result<usize> {
    close_windows_with_wait(dir, names, 600)
}

#[cfg(windows)]
pub fn close_windows_with_wait(dir: &Path, names: &[&str], wait_ms: u64) -> Result<usize> {
    if names.is_empty() || !dir.is_dir() {
        return Ok(0);
    }
    check_path(dir)?;
    let base = fs::canonicalize(dir)?;
    let pids: Vec<u32> = win32_proc::list_all_entries_in_canon_dir(&base)
        .into_iter()
        .filter(|e| matches_exe_name(Path::new(&e.exe_name), names))
        .map(|e| e.pid)
        .collect();
    if pids.is_empty() {
        return Ok(0);
    }
    let count = request_main_window_close(&pids)?;
    if count > 0 && wait_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(wait_ms));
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

#[cfg(not(windows))]
pub fn close_windows_with_wait(_: &Path, _: &[&str], _: u64) -> Result<usize> {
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
    fn _lock_file_helper_for_process_tests() {
        let Some(lock_path) = std::env::var_os("BETTERMIPC_TEST_LOCK_FILE") else {
            return;
        };
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        let _locked = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(1 | 2) // 模拟真实共享读写、不共享删除锁（如 SQLite / 句柄占用）
            .open(lock_path)
            .expect("测试子进程打开锁文件失败");
        println!("READY");
        let _ = std::io::stdout().flush();
        std::thread::sleep(std::time::Duration::from_secs(30));
    }

    #[cfg(windows)]
    struct TestChildGuard(Option<std::process::Child>);

    #[cfg(windows)]
    impl Drop for TestChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    #[cfg(windows)]
    fn spawn_sleep_child(exe: &Path) -> TestChildGuard {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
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
        TestChildGuard(Some(child))
    }

    #[cfg(windows)]
    fn spawn_file_lock_child(exe: &Path, lock_file: &Path) -> TestChildGuard {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "infra::process::tests::_lock_file_helper_for_process_tests",
                "--nocapture",
            ])
            .env("BETTERMIPC_TEST_LOCK_FILE", lock_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("拉起文件锁测试子进程失败");
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "文件锁测试子进程在就绪前意外退出");
            if line.trim() == "READY" {
                break;
            }
        }
        TestChildGuard(Some(child))
    }

    #[cfg(windows)]
    #[test]
    fn terminate_in_dir_waits_with_synchronize_re_verifies_and_respects_guards() {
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

        let mut g_target = spawn_sleep_child(&target_killable);
        let mut g_protected = spawn_sleep_child(&target_protected);
        let mut g_outside = spawn_sleep_child(&outside_killable);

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

    #[cfg(windows)]
    #[test]
    fn terminate_all_covers_interconnect_hosts_respects_dir_junction_pid_reuse_and_scm_exclusions()
    {
        use std::process::Command;

        let root = std::env::temp_dir().join(format!(
            "bettermipc_proc_kill_all_iso_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let ver_dir = root.join("6.0.2.30");
        let nested_share = ver_dir.join("MiSmartShare");
        let sibling_prefix = root.join("6.0.2.30_evil");
        let other_ver = root.join("6.0.0.39");
        let outside_midevice = root.join("MiDeviceService");
        let outside_junction_target = root.join("outside_real");
        for d in [
            &nested_share,
            &sibling_prefix,
            &other_ver,
            &outside_midevice,
            &outside_junction_target,
        ] {
            fs::create_dir_all(d).unwrap();
        }

        // 创建真实 NTFS 目录联接（无需管理员权限）：
        // 1) 目录内指向外部的联接 ver_dir\evil_link -> outside_real
        // 2) 指向 ver_dir 的外部联接 root\ver_junction -> ver_dir
        let inner_junction = ver_dir.join("evil_link");
        let outer_junction = root.join("ver_junction");
        let mk_in = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                inner_junction.to_str().unwrap(),
                outside_junction_target.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(mk_in.success(), "创建测试目录联接失败");
        let mk_out = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                outer_junction.to_str().unwrap(),
                ver_dir.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(mk_out.success(), "创建外部目标联接失败");

        let self_exe = std::env::current_exe().unwrap();
        let host_in = ver_dir.join("XiaomiHost.exe");
        let clip_in = ver_dir.join("XiaomiClipboard.exe");
        let screen_in = nested_share.join("MiScreenShare.exe");
        let protected_svc_in = ver_dir.join("XiaomiService.exe");
        let fake_midevice_in = ver_dir.join("MiDeviceService.exe");
        let sibling_host = sibling_prefix.join("XiaomiHost.exe");
        let other_ver_host = other_ver.join("XiaomiHost.exe");
        let ext_midevice = outside_midevice.join("MiDeviceService.exe");
        let ext_via_junction_real = outside_junction_target.join("ExternalApp.exe");
        let ext_via_junction_launch = inner_junction.join("ExternalApp.exe");
        for dst in [
            &host_in,
            &clip_in,
            &screen_in,
            &protected_svc_in,
            &fake_midevice_in,
            &sibling_host,
            &other_ver_host,
            &ext_midevice,
            &ext_via_junction_real,
        ] {
            fs::copy(&self_exe, dst).unwrap();
        }

        let mut g_host = spawn_sleep_child(&host_in);
        let mut g_clip = spawn_sleep_child(&clip_in);
        let mut g_screen = spawn_sleep_child(&screen_in);
        let mut g_prot_svc = spawn_sleep_child(&protected_svc_in);
        let mut g_fake_midevice = spawn_sleep_child(&fake_midevice_in);
        let mut g_sibling = spawn_sleep_child(&sibling_host);
        let mut g_other_ver = spawn_sleep_child(&other_ver_host);
        let mut g_ext_midevice = spawn_sleep_child(&ext_midevice);
        let mut g_ext_junc = spawn_sleep_child(&ext_via_junction_launch);

        // 1. 传入重解析点作为目标目录必须拒绝
        assert!(
            terminate_all_in_dir(&outer_junction, &[]).is_err(),
            "目标目录本身是 NTFS 联接时必须拒绝"
        );

        // 2. PID 复用防线：传入错误创建时间绝不可结束真实目标进程
        let canon_ver = fs::canonicalize(&ver_dir).unwrap();
        let host_pid = g_host.0.as_ref().unwrap().id();
        let reuse_out = win32_proc::terminate_verified_pid(
            host_pid,
            Some(1),
            &canon_ver,
            win32_proc::TerminateTargetFilter::AnyInDir,
            false,
            None,
        )
        .unwrap();
        assert!(
            matches!(reuse_out, win32_proc::VerifiedTerminateOutcome::NotTarget),
            "创建时间不匹配（模拟 PID 复用）时绝不可结束进程"
        );
        assert!(g_host.0.as_mut().unwrap().try_wait().unwrap().is_none());

        // 3. list_all_running_in_dir 仅列出真实位于 ver_dir 内且非外部核心的进程
        let listed = list_all_running_in_dir(&ver_dir).unwrap();
        for expected in [
            "XiaomiHost.exe",
            "XiaomiClipboard.exe",
            "MiScreenShare.exe",
            "XiaomiService.exe",
        ] {
            assert!(
                listed.iter().any(|n| n.eq_ignore_ascii_case(expected)),
                "应列出目录内进程 {expected}: {listed:?}"
            );
        }
        assert!(
            !listed
                .iter()
                .any(|n| n.eq_ignore_ascii_case("ExternalApp.exe")),
            "经由目录内联接启动的外部程序绝不可混入目录清单: {listed:?}"
        );
        assert!(
            !listed
                .iter()
                .any(|n| n.eq_ignore_ascii_case("MiDeviceService.exe")),
            "纵深防御：MiDeviceService.exe 绝不可纳入目录结束范围: {listed:?}"
        );

        // 4. 将 XiaomiService.exe 加入 SCM 未停服受保护排除集，再执行 terminate_all_in_dir_excluding
        let mut exclusions = TerminateExclusions::default();
        let prot_pid = g_prot_svc.0.as_ref().unwrap().id();
        exclusions.excluded_pids.insert(prot_pid);
        exclusions.excluded_canon_binaries.push((
            fs::canonicalize(&protected_svc_in).unwrap(),
            "服务 XiaomiService（模拟外部依赖跳过）".into(),
        ));

        let report = terminate_all_in_dir_excluding(&ver_dir, &[], &exclusions).unwrap();
        assert!(report.errors.is_empty(), "{report:?}");
        let killed_names = report.terminated_unique_names();
        for must_kill in ["XiaomiHost.exe", "XiaomiClipboard.exe", "MiScreenShare.exe"] {
            assert!(
                killed_names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(must_kill)),
                "kill-all 应结束 {must_kill}: {killed_names:?}"
            );
        }
        assert!(g_host.0.as_mut().unwrap().try_wait().unwrap().is_some());
        assert!(g_clip.0.as_mut().unwrap().try_wait().unwrap().is_some());
        assert!(g_screen.0.as_mut().unwrap().try_wait().unwrap().is_some());

        // 受 SCM 保护未停服服务、外部核心同名、前缀撞名目录、旧版本目录、外部服务及联接外进程必须全部存活！
        assert!(
            g_prot_svc.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "SCM 因外部依赖跳过或停服失败的服务进程绝不可被全扫强杀绕过保护"
        );
        assert!(
            !report.skipped_protected.is_empty(),
            "应记录受保护服务进程的跳过诊断"
        );
        assert!(
            g_fake_midevice
                .0
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none()
        );
        assert!(g_sibling.0.as_mut().unwrap().try_wait().unwrap().is_none());
        assert!(
            g_other_ver
                .0
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none()
        );
        assert!(
            g_ext_midevice
                .0
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none()
        );
        assert!(g_ext_junc.0.as_mut().unwrap().try_wait().unwrap().is_none());

        drop(g_host);
        drop(g_clip);
        drop(g_screen);
        drop(g_prot_svc);
        drop(g_fake_midevice);
        drop(g_sibling);
        drop(g_other_ver);
        drop(g_ext_midevice);
        drop(g_ext_junc);
        let _ = fs::remove_dir(&inner_junction);
        let _ = fs::remove_dir(&outer_junction);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn restart_manager_identifies_actual_file_lock_holder_pid() {
        let root = std::env::temp_dir().join(format!("bettermipc_rm_diag_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ver_dir = root.join("6.0.2.30");
        fs::create_dir_all(&ver_dir).unwrap();

        let self_exe = std::env::current_exe().unwrap();
        let holder_exe = ver_dir.join("XiaomiHost.exe");
        let bystander_exe = ver_dir.join("XiaomiClipboard.exe");
        let locked_dll = ver_dir.join("AppShorePlugs.dll");
        fs::copy(&self_exe, &holder_exe).unwrap();
        fs::copy(&self_exe, &bystander_exe).unwrap();
        fs::write(&locked_dll, b"dummy-dll").unwrap();

        let g_holder = spawn_file_lock_child(&holder_exe, &locked_dll);
        let g_bystander = spawn_sleep_child(&bystander_exe);
        let holder_pid = g_holder.0.as_ref().unwrap().id();
        let bystander_pid = g_bystander.0.as_ref().unwrap().id();

        let diag = query_file_lock_holders(std::slice::from_ref(&locked_dll), Some(&ver_dir));
        match diag {
            LockHolderDiagnostics::Found(holders) => {
                assert!(
                    holders.iter().any(|h| h.pid == holder_pid),
                    "Restart Manager 应检出真实占用进程 PID={holder_pid}: {holders:?}"
                );
                assert!(
                    !holders.iter().any(|h| h.pid == bystander_pid),
                    "仅在目录运行的无关进程 PID={bystander_pid} 不应被误报为锁持有者: {holders:?}"
                );
            }
            other => panic!("预期 Restart Manager 返回真实锁持有者，实测: {other:?}"),
        }

        drop(g_holder);
        drop(g_bystander);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn terminate_exact_rel_exe_targets_root_only_and_respects_scm_exclusions() {
        let root =
            std::env::temp_dir().join(format!("bettermipc_exact_rel_osd_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ver_dir = root.join("6.0.2.30");
        let sub_dir = ver_dir.join("Plugins");
        fs::create_dir_all(&sub_dir).unwrap();

        let self_exe = std::env::current_exe().unwrap();
        let root_osd = ver_dir.join("OSDUtility.exe");
        let sub_osd = sub_dir.join("OSDUtility.exe");
        fs::copy(&self_exe, &root_osd).unwrap();
        fs::copy(&self_exe, &sub_osd).unwrap();

        let mut g_root = spawn_sleep_child(&root_osd);
        let mut g_sub = spawn_sleep_child(&sub_osd);
        let root_pid = g_root.0.as_ref().unwrap().id();

        // 1. 携带 SCM 排除集命中根目录 OSDUtility.exe 时绝不可强杀，并如实报告未停止
        let mut excl = TerminateExclusions::default();
        excl.excluded_canon_binaries.push((
            fs::canonicalize(&root_osd).unwrap(),
            "模拟 SCM 排除保护".into(),
        ));
        let blocked =
            terminate_exact_rel_exe_in_dir_excluding(&ver_dir, "OSDUtility.exe", &excl).unwrap();
        assert!(!blocked.is_fully_stopped());
        assert!(blocked.terminated_pids.is_empty());
        assert!(!blocked.skipped_protected.is_empty());
        assert!(blocked.still_running_pids.contains(&root_pid));
        assert!(g_root.0.as_mut().unwrap().try_wait().unwrap().is_none());
        assert!(g_sub.0.as_mut().unwrap().try_wait().unwrap().is_none());

        // 2. 不在排除集内时仅精准结束根目录 OSDUtility.exe，子目录同名 Plugins\OSDUtility.exe 必须保持存活
        let done = terminate_exact_rel_exe_in_dir_excluding(
            &ver_dir,
            "OSDUtility.exe",
            &TerminateExclusions::default(),
        )
        .unwrap();
        assert!(done.is_fully_stopped(), "{done:?}");
        assert!(done.terminated_pids.contains(&root_pid));
        assert!(done.still_running_pids.is_empty());
        assert!(g_root.0.as_mut().unwrap().try_wait().unwrap().is_some());
        assert!(
            g_sub.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "精准根目录终止绝不可误杀子目录同名 Plugins\\OSDUtility.exe"
        );

        drop(g_root);
        drop(g_sub);
        let _ = fs::remove_dir_all(&root);
    }
}
