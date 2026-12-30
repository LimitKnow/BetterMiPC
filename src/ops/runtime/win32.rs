//! Windows 运行时底层只读探测与句柄绑定安全工作集回收实现。
//!
//! 仅使用标准 Win32 / NTDLL 系统接口与现有依赖（`windows-sys`、`winreg`），不修改 `Cargo.toml`。
//! - 进程快照通过 `NtQuerySystemInformation(SystemProcessInformation)` 一次原子采样获取 PID、PPID、
//!   会话、启动时间与精确私有工作集（`WorkingSetPrivateSize`），即使未提权也能准确读取系统服务进程内存。
//! - 服务状态通过只读 SCM (`SC_MANAGER_CONNECT` + `SERVICE_QUERY_STATUS`/`SERVICE_QUERY_CONFIG`) 与
//!   服务注册表交叉核查，识别 `RUNNING` / `START_PENDING` / `STOPPED` / `DeleteFlag=1` / 权限受限。
//! - 工作集回收严格使用最小权限句柄 (`PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA`)，
//!   在句柄本身二次核实启动时间、完整路径与父进程 PID 后才调用 `K32EmptyWorkingSet`。

use super::model::{
    MemoryStats, PathState, ProcessEntry, ProcessHandle, ProcessSnapshot, RuntimeOs,
    ServiceQueryState, ServiceRunState, ServiceSnapshot, TrimOsError, WindowSnapshot,
    parse_service_image_path, sanitize_display_path,
};
use super::osd_log::{
    LocalTimestamp, OsdLogStatus, default_mideviceservice_log_path, inspect_osd_log_file,
};
use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, HANDLE, HANDLE_FLAG_INHERIT, HWND,
    RECT, SetHandleInformation,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess, PROCESS_INFORMATION, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, QueryFullProcessImageNameW,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, EnumWindows, GW_OWNER, GWL_EXSTYLE, GetClassNameW, GetWindow, GetWindowLongW,
    GetWindowRect, GetWindowTextLengthW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, MSG,
    PM_REMOVE, PeekMessageW, TranslateMessage, WS_EX_TOOLWINDOW,
};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

const STATUS_SUCCESS: i32 = 0;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const SYSTEM_PROCESS_ID_INFORMATION_CLASS: u32 = 88;
const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SC_STATUS_PROCESS_INFO: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
const EVENT_MODIFY_STATE: u32 = 0x0002;
const STILL_ACTIVE: u32 = 259;
const PAGE_READWRITE: u32 = 0x04;
const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
const FILE_MAP_READ: u32 = 0x0004;
pub(super) const WAIT_OBJECT_0: u32 = 0x0000_0000;
pub(super) const WAIT_ABANDONED: u32 = 0x0000_0080;
pub(super) const WAIT_TIMEOUT: u32 = 0x0000_0102;
pub(super) const WAIT_INFINITE: u32 = 0xFFFF_FFFF;
const QS_ALLINPUT: u32 = 0x04FF;
const MWMO_INPUTAVAILABLE: u32 = 0x0004;
const WINEVENT_OUTOFCONTEXT: u32 = 0x0000;
const EVENT_OBJECT_CREATE: u32 = 0x8000;
const EVENT_OBJECT_HIDE: u32 = 0x8003;
const EVENT_SYSTEM_MINIMIZESTART: u32 = 0x0016;
const EVENT_SYSTEM_MINIMIZEEND: u32 = 0x0017;
const EVENT_OBJECT_CLOAKED: u32 = 0x8017;
const EVENT_OBJECT_UNCLOAKED: u32 = 0x8018;
const OBJID_WINDOW: i32 = 0;
const CHILDID_SELF: i32 = 0;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileTime {
    low_date_time: u32,
    high_date_time: u32,
}

impl FileTime {
    fn to_u64(self) -> u64 {
        (u64::from(self.high_date_time) << 32) | u64::from(self.low_date_time)
    }

    fn from_u64(v: u64) -> Self {
        Self {
            low_date_time: v as u32,
            high_date_time: (v >> 32) as u32,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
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
pub(super) struct SystemProcessInformation {
    pub(super) next_entry_offset: u32,
    number_of_threads: u32,
    pub(super) working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    pub(super) create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    pub(super) unique_process_id: usize,
    pub(super) inherited_from_unique_process_id: usize,
    handle_count: u32,
    pub(super) session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    pub(super) working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pub(super) pagefile_usage: usize,
    peak_pagefile_usage: usize,
    pub(super) private_page_count: usize,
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

#[repr(C)]
pub(super) struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: i32,
    pub(super) unique_process_id: usize,
    pub(super) inherited_from_unique_process_id: usize,
}

#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCountersEx {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCountersEx2 {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
    private_working_set_size: usize,
    shared_commit_usage: u64,
}

#[repr(C)]
#[derive(Default)]
struct ServiceStatusProcess {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
    dw_process_id: u32,
    dw_service_flags: u32,
}

#[repr(C)]
struct QueryServiceConfigWStruct {
    dw_service_type: u32,
    dw_start_type: u32,
    dw_error_control: u32,
    lp_binary_path_name: *mut u16,
    lp_load_order_group: *mut u16,
    dw_tag_id: u32,
    lp_dependencies: *mut u16,
    lp_service_start_name: *mut u16,
    lp_display_name: *mut u16,
}

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcessId() -> u32;
    fn GetProcessId(process: HANDLE) -> u32;
    fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
    fn GetProcessTimes(
        h_process: HANDLE,
        lp_creation_time: *mut FileTime,
        lp_exit_time: *mut FileTime,
        lp_kernel_time: *mut FileTime,
        lp_user_time: *mut FileTime,
    ) -> i32;
    fn QueryDosDeviceW(lp_device_name: *const u16, lp_target_path: *mut u16, ucch_max: u32) -> u32;
    fn K32EmptyWorkingSet(h_process: HANDLE) -> i32;
    fn K32GetProcessMemoryInfo(process: HANDLE, ppsmem_counters: *mut c_void, cb: u32) -> i32;
    fn GetLocalTime(lp_system_time: *mut SystemTime);
    fn FileTimeToSystemTime(lp_file_time: *const FileTime, lp_system_time: *mut SystemTime) -> i32;
    fn SystemTimeToTzSpecificLocalTime(
        lp_time_zone_information: *const c_void,
        lp_universal_time: *const SystemTime,
        lp_local_time: *mut SystemTime,
    ) -> i32;
    fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
    fn GetStdHandle(n_std_handle: u32) -> HANDLE;
    fn GetFileType(h_file: HANDLE) -> u32;
    fn CreatePipe(
        h_read_pipe: *mut HANDLE,
        h_write_pipe: *mut HANDLE,
        lp_pipe_attributes: *const c_void,
        n_size: u32,
    ) -> i32;
    fn CreateMutexW(
        lp_mutex_attributes: *const c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> HANDLE;
    fn OpenMutexW(dw_desired_access: u32, b_inherit_handle: i32, lp_name: *const u16) -> HANDLE;
    fn ReleaseMutex(h_mutex: HANDLE) -> i32;
    fn CreateEventW(
        lp_event_attributes: *const c_void,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> HANDLE;
    fn OpenEventW(dw_desired_access: u32, b_inherit_handle: i32, lp_name: *const u16) -> HANDLE;
    fn SetEvent(h_event: HANDLE) -> i32;
    fn ResetEvent(h_event: HANDLE) -> i32;
    fn CreateFileMappingW(
        h_file: HANDLE,
        lp_file_mapping_attributes: *const c_void,
        fl_protect: u32,
        dw_maximum_size_high: u32,
        dw_maximum_size_low: u32,
        lp_name: *const u16,
    ) -> HANDLE;
    fn OpenFileMappingW(
        dw_desired_access: u32,
        b_inherit_handle: i32,
        lp_name: *const u16,
    ) -> HANDLE;
    fn MapViewOfFile(
        h_file_mapping_object: HANDLE,
        dw_desired_access: u32,
        dw_file_offset_high: u32,
        dw_file_offset_low: u32,
        dw_number_of_bytes_to_map: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(lp_base_address: *const c_void) -> i32;
}

type WinEventProc = unsafe extern "system" fn(
    h_win_event_hook: *mut c_void,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    id_child: i32,
    id_event_thread: u32,
    dwms_event_time: u32,
);

#[link(name = "user32")]
unsafe extern "system" {
    fn SetWinEventHook(
        event_min: u32,
        event_max: u32,
        hmod_win_event_proc: *mut c_void,
        pfn_win_event_proc: WinEventProc,
        id_process: u32,
        id_thread: u32,
        dw_flags: u32,
    ) -> *mut c_void;
    fn UnhookWinEvent(h_win_event_hook: *mut c_void) -> i32;
    fn MsgWaitForMultipleObjectsEx(
        n_count: u32,
        p_handles: *const HANDLE,
        dw_milliseconds: u32,
        dw_wake_mask: u32,
        dw_flags: u32,
    ) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(
        lp_machine_name: *const u16,
        lp_database_name: *const u16,
        dw_desired_access: u32,
    ) -> *mut c_void;
    fn OpenServiceW(
        h_sc_manager: *mut c_void,
        lp_service_name: *const u16,
        dw_desired_access: u32,
    ) -> *mut c_void;
    fn QueryServiceStatusEx(
        h_service: *mut c_void,
        info_level: u32,
        lp_buffer: *mut u8,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;
    fn QueryServiceConfigW(
        h_service: *mut c_void,
        lp_service_config: *mut u8,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;
    fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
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

struct SafeScHandle(*mut c_void);

impl Drop for SafeScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn load_nt_query_system_information() -> Option<NtQuerySystemInformationFn> {
    let module_name = to_wide_null("ntdll.dll");
    let hmod = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if hmod.is_null() {
        return None;
    }
    let proc = unsafe { GetProcAddress(hmod, c"NtQuerySystemInformation".as_ptr().cast()) };
    if proc.is_null() {
        return None;
    }
    Some(unsafe { std::mem::transmute::<*mut c_void, NtQuerySystemInformationFn>(proc) })
}

fn load_nt_query_information_process() -> Option<NtQueryInformationProcessFn> {
    let module_name = to_wide_null("ntdll.dll");
    let hmod = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if hmod.is_null() {
        return None;
    }
    let proc = unsafe { GetProcAddress(hmod, c"NtQueryInformationProcess".as_ptr().cast()) };
    if proc.is_null() {
        return None;
    }
    Some(unsafe { std::mem::transmute::<*mut c_void, NtQueryInformationProcessFn>(proc) })
}

pub(super) fn now_local_windows() -> LocalTimestamp {
    let mut st = SystemTime::default();
    unsafe {
        GetLocalTime(&mut st);
    }
    LocalTimestamp::new(
        i32::from(st.year),
        st.month as u8,
        st.day as u8,
        st.hour as u8,
        st.minute as u8,
        st.second as u8,
    )
    .unwrap_or(LocalTimestamp {
        year: 1970,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    })
}

pub(super) fn filetime_to_local_windows(filetime_100ns: u64) -> Option<LocalTimestamp> {
    if filetime_100ns == 0 {
        return None;
    }
    let ft = FileTime::from_u64(filetime_100ns);
    let mut utc_st = SystemTime::default();
    let mut local_st = SystemTime::default();
    let ok = unsafe {
        FileTimeToSystemTime(&ft, &mut utc_st) != 0
            && SystemTimeToTzSpecificLocalTime(ptr::null(), &utc_st, &mut local_st) != 0
    };
    if !ok {
        return None;
    }
    LocalTimestamp::new(
        i32::from(local_st.year),
        local_st.month as u8,
        local_st.day as u8,
        local_st.hour as u8,
        local_st.minute as u8,
        local_st.second as u8,
    )
}

/// 构建 `\Device\HarddiskVolumeX` -> `C:` 映射表（按前缀长度降序，避免 Volume1 误匹配 Volume10）。
fn build_dos_device_map() -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut buf = vec![0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide = to_wide_null(&drive);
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

fn query_image_path_via_handle(handle: HANDLE) -> Result<PathBuf, u32> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
    };
    if ok != 0 && len > 0 {
        return Ok(PathBuf::from(String::from_utf16_lossy(
            &buf[..len as usize],
        )));
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_INSUFFICIENT_BUFFER {
        buf.resize(4096, 0);
        len = buf.len() as u32;
        let ok2 = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        if ok2 != 0 && len > 0 {
            return Ok(PathBuf::from(String::from_utf16_lossy(
                &buf[..len as usize],
            )));
        }
        return Err(unsafe { GetLastError() });
    }
    Err(err)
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

fn query_process_path_readonly(
    pid: u32,
    nt_query: Option<NtQuerySystemInformationFn>,
    device_map: &[(String, String)],
) -> PathState {
    if pid == 0 || pid == 4 {
        return PathState::Unavailable;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if !handle.is_null() {
        let _guard = SafeHandle(handle);
        match query_image_path_via_handle(handle) {
            Ok(p) => return PathState::Known(p),
            Err(code) if code == ERROR_ACCESS_DENIED => {}
            Err(_) => return PathState::Unavailable,
        }
    } else {
        let err = unsafe { GetLastError() };
        if err == ERROR_INVALID_PARAMETER {
            return PathState::Unavailable;
        }
        if err != ERROR_ACCESS_DENIED {
            return PathState::Unavailable;
        }
    }

    // 未提权查询 Session 0 / SYSTEM 服务进程时，回退只读 NtQuerySystemInformation(SystemProcessIdInformation)。
    if let Some(nq) = nt_query
        && let Some(p) = query_image_path_via_nt_pid(nq, pid, device_map)
    {
        return PathState::Known(p);
    }
    PathState::AccessDenied
}

/// 原子拉取 `SystemProcessInformation` 原始缓冲区并解析进程项。
fn query_nt_process_table(nt_query: NtQuerySystemInformationFn) -> Result<Vec<NtRawProcessRow>> {
    let mut cap_u64 = 32_768usize; // 256 KiB（8 字节对齐）
    let max_u64 = 8 * 1024 * 1024usize; // 64 MiB 安全上限
    let mut buf: Vec<u64> = vec![0u64; cap_u64];
    let mut ret_len: u32 = 0;

    for _ in 0..9 {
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
            let valid_bytes = if ret_len > 0 && (ret_len as usize) <= buf.len() * size_of::<u64>() {
                ret_len as usize
            } else {
                buf.len() * size_of::<u64>()
            };
            return parse_nt_process_buffer(&buf, valid_bytes);
        }
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let needed_u64 = ((ret_len as usize) / size_of::<u64>())
                .saturating_add(16_384)
                .max(cap_u64.saturating_mul(2));
            if needed_u64 > max_u64 {
                bail!("系统进程快照缓冲区超过安全上限");
            }
            cap_u64 = needed_u64;
            buf.resize(cap_u64, 0);
            continue;
        }
        bail!(
            "NtQuerySystemInformation(SystemProcessInformation) 失败 (NTSTATUS=0x{:08x})",
            status as u32
        );
    }
    bail!("NtQuerySystemInformation(SystemProcessInformation) 重试后仍返回长度不足")
}

struct NtRawProcessRow {
    pid: u32,
    parent_pid: u32,
    session_id: u32,
    create_time_100ns: Option<u64>,
    name: String,
    memory: MemoryStats,
}

fn parse_nt_process_buffer(buf: &[u64], valid_bytes: usize) -> Result<Vec<NtRawProcessRow>> {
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
        if pid != 0 {
            let name = if !spi.image_name.buffer.is_null() && spi.image_name.length >= 2 {
                let units = (spi.image_name.length as usize) / 2;
                let ptr_addr = spi.image_name.buffer as usize;
                let buf_start = base as usize;
                let buf_end = buf_start.saturating_add(valid_bytes);
                let byte_span = units.saturating_mul(2);
                if ptr_addr >= buf_start && ptr_addr.saturating_add(byte_span) <= buf_end {
                    let slice = unsafe { std::slice::from_raw_parts(spi.image_name.buffer, units) };
                    String::from_utf16_lossy(slice)
                } else {
                    String::new()
                }
            } else {
                String::new()
            };

            let pws = u64::try_from(spi.working_set_private_size).unwrap_or(0);
            let ws = spi.working_set_size as u64;
            let commit = (spi.pagefile_usage.max(spi.private_page_count)) as u64;
            let create_time_100ns = if spi.create_time > 0 {
                Some(spi.create_time as u64)
            } else {
                None
            };

            rows.push(NtRawProcessRow {
                pid,
                parent_pid: spi.inherited_from_unique_process_id as u32,
                session_id: spi.session_id,
                create_time_100ns,
                name,
                memory: MemoryStats::from_nt_private_ws(pws, ws, commit),
            });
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

    Ok(rows)
}

fn lookup_exact_private_ws_for_pid(pid: u32, expected_create_time: u64) -> Option<MemoryStats> {
    let nq = load_nt_query_system_information()?;
    let rows = query_nt_process_table(nq).ok()?;
    rows.into_iter()
        .find(|r| r.pid == pid && r.create_time_100ns == Some(expected_create_time))
        .map(|r| r.memory)
}

struct Win32ProcessHandle {
    handle: SafeHandle,
    pid: u32,
}

impl Win32ProcessHandle {
    fn open(pid: u32, desired_access: u32) -> Result<Self, TrimOsError> {
        let h = unsafe { OpenProcess(desired_access, 0, pid) };
        if h.is_null() {
            let code = unsafe { GetLastError() };
            return Err(match code {
                ERROR_ACCESS_DENIED => TrimOsError::AccessDenied(code),
                ERROR_INVALID_PARAMETER => TrimOsError::ProcessExited,
                other => TrimOsError::OsError(other, "OpenProcess 失败".to_string()),
            });
        }
        Ok(Self {
            handle: SafeHandle(h),
            pid,
        })
    }
}

impl ProcessHandle for Win32ProcessHandle {
    fn is_alive(&self) -> Result<bool, TrimOsError> {
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let ok = unsafe {
            GetProcessTimes(
                self.handle.0,
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(match code {
                ERROR_ACCESS_DENIED => TrimOsError::AccessDenied(code),
                ERROR_INVALID_PARAMETER => TrimOsError::ProcessExited,
                other => TrimOsError::OsError(other, "GetProcessTimes 失败".to_string()),
            });
        }
        if exit.to_u64() != 0 {
            return Ok(false);
        }
        let mut exit_code: u32 = 0;
        let ok_code = unsafe { GetExitCodeProcess(self.handle.0, &mut exit_code) };
        if ok_code == 0 {
            let code = unsafe { GetLastError() };
            return Err(match code {
                ERROR_ACCESS_DENIED => TrimOsError::AccessDenied(code),
                ERROR_INVALID_PARAMETER => TrimOsError::ProcessExited,
                other => TrimOsError::OsError(other, "GetExitCodeProcess 失败".to_string()),
            });
        }
        Ok(exit_code == STILL_ACTIVE)
    }

    fn query_create_time_100ns(&self) -> Result<u64, TrimOsError> {
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let ok = unsafe {
            GetProcessTimes(
                self.handle.0,
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(match code {
                ERROR_ACCESS_DENIED => TrimOsError::AccessDenied(code),
                ERROR_INVALID_PARAMETER => TrimOsError::ProcessExited,
                other => TrimOsError::OsError(other, "GetProcessTimes 失败".to_string()),
            });
        }
        Ok(creation.to_u64())
    }

    fn query_image_path(&self) -> Result<PathBuf, TrimOsError> {
        query_image_path_via_handle(self.handle.0).map_err(|code| match code {
            ERROR_ACCESS_DENIED => TrimOsError::AccessDenied(code),
            ERROR_INVALID_PARAMETER => TrimOsError::ProcessExited,
            other => TrimOsError::OsError(other, "QueryFullProcessImageNameW 失败".to_string()),
        })
    }

    fn query_parent_pid(&self) -> Result<u32, TrimOsError> {
        let Some(nqip) = load_nt_query_information_process() else {
            return Err(TrimOsError::OsError(
                0,
                "NtQueryInformationProcess 不可用".to_string(),
            ));
        };
        let mut pbi: ProcessBasicInformation = unsafe { zeroed() };
        let mut ret_len: u32 = 0;
        let status = unsafe {
            nqip(
                self.handle.0,
                PROCESS_BASIC_INFORMATION_CLASS,
                (&mut pbi as *mut ProcessBasicInformation).cast(),
                size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            )
        };
        if status != STATUS_SUCCESS {
            return Err(TrimOsError::OsError(
                status as u32,
                "NtQueryInformationProcess(ProcessBasicInformation) 失败".to_string(),
            ));
        }
        Ok(pbi.inherited_from_unique_process_id as u32)
    }

    fn query_session_id(&self) -> Result<u32, TrimOsError> {
        let handle_pid = unsafe { GetProcessId(self.handle.0) };
        if handle_pid == 0 || handle_pid != self.pid {
            return Err(TrimOsError::ProcessExited);
        }
        let mut session = 0u32;
        if unsafe { ProcessIdToSessionId(handle_pid, &mut session) } == 0 {
            let code = unsafe { GetLastError() };
            return Err(match code {
                ERROR_ACCESS_DENIED => TrimOsError::AccessDenied(code),
                ERROR_INVALID_PARAMETER => TrimOsError::ProcessExited,
                other => TrimOsError::OsError(other, "ProcessIdToSessionId 失败".to_string()),
            });
        }
        Ok(session)
    }

    fn query_memory(&self) -> MemoryStats {
        // 优先通过 PID + 创建时间精确匹配 NtQuerySystemInformation.WorkingSetPrivateSize，
        // 同步读取句柄上的 K32GetProcessMemoryInfo 作为总工作集对照与兜底。
        let nt_mem = self
            .query_create_time_100ns()
            .ok()
            .and_then(|ct| lookup_exact_private_ws_for_pid(self.pid, ct));

        let mut pmc = ProcessMemoryCountersEx {
            cb: size_of::<ProcessMemoryCountersEx>() as u32,
            ..Default::default()
        };
        let pmc_ok = unsafe {
            K32GetProcessMemoryInfo(
                self.handle.0,
                (&mut pmc as *mut ProcessMemoryCountersEx).cast(),
                pmc.cb,
            )
        } != 0;

        match (nt_mem, pmc_ok) {
            (Some(mut m), true) => {
                m.working_set_bytes = Some(pmc.working_set_size as u64);
                m.private_commit_bytes = Some(pmc.private_usage as u64);
                m
            }
            (Some(m), false) => m,
            (None, true) => MemoryStats::from_working_set_fallback(
                pmc.working_set_size as u64,
                Some(pmc.private_usage as u64),
            ),
            (None, false) => MemoryStats::default(),
        }
    }

    fn empty_working_set(&self) -> Result<(), TrimOsError> {
        let ok = unsafe { K32EmptyWorkingSet(self.handle.0) };
        if ok != 0 {
            return Ok(());
        }
        let code = unsafe { GetLastError() };
        Err(match code {
            ERROR_ACCESS_DENIED => TrimOsError::AccessDenied(code),
            ERROR_INVALID_PARAMETER => TrimOsError::ProcessExited,
            other => TrimOsError::OsError(other, "K32EmptyWorkingSet 调用失败".to_string()),
        })
    }
}

struct ServiceRegSnapshot {
    start_mode: String,
    delete_flag: bool,
    image_path: Option<PathBuf>,
}

fn read_service_registry(name: &str) -> Result<Option<ServiceRegSnapshot>, String> {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = match hklm.open_subkey_with_flags(&subkey, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("读取服务注册表失败: {e}")),
    };
    let delete_flag = key
        .get_value::<u32, _>("DeleteFlag")
        .map(|v| v != 0)
        .unwrap_or(false);
    let delayed = key
        .get_value::<u32, _>("DelayedAutostart")
        .map(|v| v != 0)
        .unwrap_or(false);
    let start_mode = match key.get_value::<u32, _>("Start") {
        Ok(0) => "boot".to_string(),
        Ok(1) => "system".to_string(),
        Ok(2) => {
            if delayed {
                "delayed-auto".to_string()
            } else {
                "auto".to_string()
            }
        }
        Ok(3) => "demand".to_string(),
        Ok(4) => "disabled".to_string(),
        _ => "unknown".to_string(),
    };
    let image_path = key
        .get_value::<String, _>("ImagePath")
        .ok()
        .and_then(|raw| parse_service_image_path(&raw));

    Ok(Some(ServiceRegSnapshot {
        start_mode,
        delete_flag,
        image_path,
    }))
}

fn map_scm_start_type(dw_start_type: u32, reg_start_mode: Option<&str>) -> String {
    match dw_start_type {
        0 => "boot".to_string(),
        1 => "system".to_string(),
        2 => {
            if reg_start_mode == Some("delayed-auto") {
                "delayed-auto".to_string()
            } else {
                "auto".to_string()
            }
        }
        3 => "demand".to_string(),
        4 => "disabled".to_string(),
        _ => reg_start_mode.unwrap_or("unknown").to_string(),
    }
}

fn read_wide_cstr(ptr_u16: *const u16) -> Option<String> {
    if ptr_u16.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while len < 4096 && *ptr_u16.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr_u16, len);
        Some(String::from_utf16_lossy(slice))
    }
}

fn query_service_win32(name: &str) -> ServiceSnapshot {
    let reg_res = read_service_registry(name);
    let scm_raw = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm_raw.is_null() {
        let code = unsafe { GetLastError() };
        let q = if code == ERROR_ACCESS_DENIED {
            ServiceQueryState::AccessDenied(format!("OpenSCManagerW 拒绝访问 (error {code})"))
        } else {
            ServiceQueryState::QueryError(format!("OpenSCManagerW 失败 (error {code})"))
        };
        return ServiceSnapshot {
            name: name.to_string(),
            query: q,
        };
    }
    let _scm = SafeScHandle(scm_raw);

    let wide_name = to_wide_null(name);
    let mut has_config_access = true;
    let mut svc_raw = unsafe {
        OpenServiceW(
            scm_raw,
            wide_name.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    };
    if svc_raw.is_null() {
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED {
            has_config_access = false;
            svc_raw = unsafe { OpenServiceW(scm_raw, wide_name.as_ptr(), SERVICE_QUERY_STATUS) };
        }
        if svc_raw.is_null() {
            let final_code = unsafe { GetLastError() };
            let query = match final_code {
                ERROR_SERVICE_DOES_NOT_EXIST => match reg_res {
                    Ok(None) => ServiceQueryState::NotInstalled,
                    Ok(Some(reg)) if reg.delete_flag => ServiceQueryState::OrphanPendingDelete {
                        image_path: reg.image_path,
                    },
                    Ok(Some(reg)) => ServiceQueryState::RegistryOnlyPendingReboot {
                        start_mode: reg.start_mode,
                        image_path: reg.image_path,
                    },
                    Err(e) => ServiceQueryState::QueryError(e),
                },
                ERROR_ACCESS_DENIED => ServiceQueryState::AccessDenied(format!(
                    "OpenServiceW 拒绝访问 (error {final_code})"
                )),
                other => {
                    ServiceQueryState::QueryError(format!("OpenServiceW 失败 (error {other})"))
                }
            };
            return ServiceSnapshot {
                name: name.to_string(),
                query,
            };
        }
    }
    let _svc = SafeScHandle(svc_raw);

    let mut ssp = ServiceStatusProcess::default();
    let mut bytes_needed = 0u32;
    let ok_status = unsafe {
        QueryServiceStatusEx(
            svc_raw,
            SC_STATUS_PROCESS_INFO,
            (&mut ssp as *mut ServiceStatusProcess).cast(),
            size_of::<ServiceStatusProcess>() as u32,
            &mut bytes_needed,
        )
    };
    if ok_status == 0 {
        let code = unsafe { GetLastError() };
        let q = if code == ERROR_ACCESS_DENIED {
            ServiceQueryState::AccessDenied(format!("QueryServiceStatusEx 拒绝访问 (error {code})"))
        } else {
            ServiceQueryState::QueryError(format!("QueryServiceStatusEx 失败 (error {code})"))
        };
        return ServiceSnapshot {
            name: name.to_string(),
            query: q,
        };
    }

    let state = match ssp.dw_current_state {
        1 => ServiceRunState::Stopped,
        2 => ServiceRunState::StartPending,
        3 => ServiceRunState::StopPending,
        4 => ServiceRunState::Running,
        5..=7 => ServiceRunState::Paused,
        other => ServiceRunState::Other(other),
    };
    let pid = (ssp.dw_process_id != 0).then_some(ssp.dw_process_id);

    let reg_opt = reg_res.as_ref().ok().and_then(Option::as_ref);
    let mut marked_for_delete = reg_opt.is_some_and(|r| r.delete_flag);
    let mut start_mode = reg_opt
        .map(|r| r.start_mode.clone())
        .unwrap_or_else(|| "unknown".to_string());
    let mut image_path = reg_opt.and_then(|r| r.image_path.clone());

    if has_config_access {
        let mut needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(svc_raw, ptr::null_mut(), 0, &mut needed) };
        let err = unsafe { GetLastError() };
        if err == ERROR_SERVICE_MARKED_FOR_DELETE {
            marked_for_delete = true;
        } else if err == ERROR_INSUFFICIENT_BUFFER && needed > 0 && needed <= 65_536 {
            let mut cfg_buf = vec![0u8; needed as usize];
            let ok_cfg =
                unsafe { QueryServiceConfigW(svc_raw, cfg_buf.as_mut_ptr(), needed, &mut needed) };
            if ok_cfg != 0 && cfg_buf.len() >= size_of::<QueryServiceConfigWStruct>() {
                let cfg = unsafe { &*cfg_buf.as_ptr().cast::<QueryServiceConfigWStruct>() };
                start_mode =
                    map_scm_start_type(cfg.dw_start_type, reg_opt.map(|r| r.start_mode.as_str()));
                if image_path.is_none()
                    && let Some(raw_bin) = read_wide_cstr(cfg.lp_binary_path_name)
                {
                    image_path = parse_service_image_path(&raw_bin);
                }
            } else if unsafe { GetLastError() } == ERROR_SERVICE_MARKED_FOR_DELETE {
                marked_for_delete = true;
            }
        }
    }

    ServiceSnapshot {
        name: name.to_string(),
        query: ServiceQueryState::Installed {
            state,
            start_mode,
            pid,
            image_path,
            marked_for_delete,
        },
    }
}

pub(super) struct Win32RuntimeOs;

impl RuntimeOs for Win32RuntimeOs {
    fn now_local(&self) -> LocalTimestamp {
        now_local_windows()
    }

    fn current_session_id(&self) -> Result<u32> {
        let self_pid = unsafe { GetCurrentProcessId() };
        let mut sess = 0u32;
        if unsafe { ProcessIdToSessionId(self_pid, &mut sess) } == 0 {
            return Err(std::io::Error::last_os_error()).context("获取当前进程会话 ID 失败");
        }
        Ok(sess)
    }

    fn snapshot_processes(&self) -> Result<ProcessSnapshot> {
        let nq = load_nt_query_system_information()
            .context("无法加载 ntdll!NtQuerySystemInformation，无法执行进程快照")?;
        let raw_rows = query_nt_process_table(nq)?;
        let device_map = build_dos_device_map();

        let processes = raw_rows
            .into_iter()
            .map(|row| {
                let exe_path = query_process_path_readonly(row.pid, Some(nq), &device_map);
                let name = if row.name.is_empty() {
                    match &exe_path {
                        PathState::Known(p) => p
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("<unknown>")
                            .to_string(),
                        _ => format!("<PID:{}>", row.pid),
                    }
                } else {
                    row.name
                };
                ProcessEntry {
                    pid: row.pid,
                    parent_pid: row.parent_pid,
                    name,
                    session_id: Some(row.session_id),
                    create_time_100ns: row.create_time_100ns,
                    exe_path,
                    memory: row.memory,
                }
            })
            .collect();

        Ok(ProcessSnapshot {
            processes,
            metric_note: "私有工作集 = NtQuerySystemInformation(SystemProcessInformation).WorkingSetPrivateSize（进程独占常驻物理内存，口径接近任务管理器「内存(活动专用工作集)」）；无法读取项按未知单独标注，不折算为 0。".to_string(),
        })
    }

    fn query_service(&self, name: &str) -> ServiceSnapshot {
        query_service_win32(name)
    }

    fn list_top_level_windows(&self, pids: &[u32]) -> Result<Vec<WindowSnapshot>> {
        if pids.is_empty() {
            return Ok(Vec::new());
        }
        struct EnumCtx<'a> {
            pids: &'a [u32],
            found: Vec<WindowSnapshot>,
        }
        unsafe extern "system" fn callback(hwnd: HWND, lparam: isize) -> i32 {
            unsafe {
                let ctx = &mut *(lparam as *mut EnumCtx<'_>);
                let mut pid = 0u32;
                GetWindowThreadProcessId(hwnd, &mut pid);
                if pid != 0 && ctx.pids.contains(&pid) {
                    let is_visible = IsWindowVisible(hwnd) != 0;
                    let is_iconic = IsIconic(hwnd) != 0;
                    let has_owner = !GetWindow(hwnd, GW_OWNER).is_null();
                    let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
                    let is_tool_window = (ex_style & WS_EX_TOOLWINDOW) != 0;
                    let title_len = GetWindowTextLengthW(hwnd).max(0) as usize;
                    let mut class_buf = [0u16; 256];
                    let class_len =
                        GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32).max(0)
                            as usize;
                    let class_name = String::from_utf16_lossy(&class_buf[..class_len]);
                    let mut rect = RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    let rect_wh = if GetWindowRect(hwnd, &mut rect) != 0 {
                        Some((rect.right - rect.left, rect.bottom - rect.top))
                    } else {
                        None
                    };
                    ctx.found.push(WindowSnapshot {
                        pid,
                        is_visible,
                        is_iconic,
                        has_owner,
                        is_tool_window,
                        ex_style,
                        class_name,
                        title_len,
                        rect_wh,
                    });
                }
            }
            1
        }

        let mut ctx = EnumCtx {
            pids,
            found: Vec::new(),
        };
        let ok = unsafe { EnumWindows(Some(callback), (&mut ctx as *mut EnumCtx<'_>) as isize) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error())
                .context("EnumWindows 枚举顶层窗口失败（桌面会话可能受限）");
        }
        Ok(ctx.found)
    }

    fn inspect_osd_log(
        &self,
        now_local: LocalTimestamp,
        mi_device_service_start: Option<LocalTimestamp>,
    ) -> OsdLogStatus {
        let log_path = default_mideviceservice_log_path();
        let display = sanitize_display_path(&log_path);
        inspect_osd_log_file(
            &log_path,
            display,
            now_local,
            mi_device_service_start,
            filetime_to_local_windows,
        )
    }

    fn filetime_to_local(&self, filetime_100ns: u64) -> Option<LocalTimestamp> {
        filetime_to_local_windows(filetime_100ns)
    }

    fn check_disk_presence(&self, dir: &Path, rel_paths: &[&str]) -> Vec<String> {
        rel_paths
            .iter()
            .filter_map(|&rel| {
                let p = dir.join(rel);
                p.is_file().then(|| rel.to_string())
            })
            .collect()
    }

    fn open_process_for_query(&self, pid: u32) -> Result<Box<dyn ProcessHandle>, TrimOsError> {
        let h = Win32ProcessHandle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        Ok(Box::new(h))
    }

    fn open_process_for_trim(&self, pid: u32) -> Result<Box<dyn ProcessHandle>, TrimOsError> {
        let h =
            Win32ProcessHandle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA)?;
        Ok(Box::new(h))
    }
}

// =========================================================================
// 自动回收监听底层 Win32 原语（单实例互斥、快速停止事件、页文件共享内存、WinEvent）
// =========================================================================

pub(super) struct Win32SafeHandle(HANDLE);

impl Win32SafeHandle {
    pub(super) fn raw(&self) -> HANDLE {
        self.0
    }

    pub(super) fn is_signaled(&self) -> bool {
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
    }
}

impl Drop for Win32SafeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

pub(super) struct OwnedNamedMutex(HANDLE);

impl Drop for OwnedNamedMutex {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = ReleaseMutex(self.0);
                let _ = CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// 非阻塞尝试独占当前会话命名的互斥体；已被占用返回 `Ok(None)`，权限受限（高权限持有）返回 `Err`。
pub(super) fn try_acquire_named_mutex(name: &str) -> Result<Option<OwnedNamedMutex>> {
    let wide = to_wide_null(name);
    let h = unsafe { CreateMutexW(ptr::null(), 0, wide.as_ptr()) };
    if h.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            bail!("同名监听或回收互斥体已被高权限进程占用 (Win32 error 5)");
        }
        bail!("创建互斥体 {name} 失败 (Win32 error {err})");
    }
    match unsafe { WaitForSingleObject(h, 0) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Some(OwnedNamedMutex(h))),
        WAIT_TIMEOUT => {
            unsafe {
                let _ = CloseHandle(h);
            }
            Ok(None)
        }
        other => {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = CloseHandle(h);
            }
            bail!("检查互斥体 {name} 失败 (wait=0x{other:x}, err={err})");
        }
    }
}

/// 有界超时获取命名互斥体（用于共享状态区短时跨进程同步，避免数据竞争且绝不长期阻塞）。
pub(super) fn acquire_named_mutex_timed(
    name: &str,
    timeout_ms: u32,
) -> Result<Option<OwnedNamedMutex>> {
    let wide = to_wide_null(name);
    let h = unsafe { CreateMutexW(ptr::null(), 0, wide.as_ptr()) };
    if h.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Ok(None);
        }
        bail!("创建同步互斥体 {name} 失败 (Win32 error {err})");
    }
    match unsafe { WaitForSingleObject(h, timeout_ms) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Some(OwnedNamedMutex(h))),
        WAIT_TIMEOUT => {
            unsafe {
                let _ = CloseHandle(h);
            }
            Ok(None)
        }
        other => {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = CloseHandle(h);
            }
            bail!("获取同步互斥体 {name} 失败 (wait=0x{other:x}, err={err})");
        }
    }
}

/// 判断当前进程的标准输入与标准输出是否同时为匿名管道（用于识别由 `start_watcher` 发起的双向可靠握手）。
pub(super) fn stdio_both_pipes() -> bool {
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const FILE_TYPE_PIPE: u32 = 0x0003;
    let invalid = (-1isize) as HANDLE;
    unsafe {
        let hi = GetStdHandle(STD_INPUT_HANDLE);
        let ho = GetStdHandle(STD_OUTPUT_HANDLE);
        !hi.is_null()
            && hi != invalid
            && !ho.is_null()
            && ho != invalid
            && GetFileType(hi) == FILE_TYPE_PIPE
            && GetFileType(ho) == FILE_TYPE_PIPE
    }
}

/// 探测命名互斥体是否正被其他存活进程持有（不依赖共享内存数据）。
pub(super) enum NamedMutexProbe {
    NotRunning,
    RunningAccessible,
    RunningAccessDenied,
}

pub(super) fn probe_named_mutex(name: &str) -> Result<NamedMutexProbe> {
    let wide = to_wide_null(name);
    let h = unsafe { OpenMutexW(SYNCHRONIZE_ACCESS, 0, wide.as_ptr()) };
    if h.is_null() {
        let err = unsafe { GetLastError() };
        return match err {
            ERROR_FILE_NOT_FOUND => Ok(NamedMutexProbe::NotRunning),
            ERROR_ACCESS_DENIED => Ok(NamedMutexProbe::RunningAccessDenied),
            other => bail!("探测互斥体 {name} 失败 (Win32 error {other})"),
        };
    }
    let wait = unsafe { WaitForSingleObject(h, 0) };
    match wait {
        WAIT_TIMEOUT => {
            unsafe {
                let _ = CloseHandle(h);
            }
            Ok(NamedMutexProbe::RunningAccessible)
        }
        WAIT_OBJECT_0 | WAIT_ABANDONED => {
            unsafe {
                let _ = ReleaseMutex(h);
                let _ = CloseHandle(h);
            }
            Ok(NamedMutexProbe::NotRunning)
        }
        other => {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = CloseHandle(h);
            }
            bail!("检测互斥体 {name} 占用态失败 (wait=0x{other:x}, err={err})");
        }
    }
}

/// 等待命名互斥体被持有者释放（用于验证监听已真正退出，不信任共享内存中的 PID）。
pub(super) fn wait_named_mutex_released(name: &str, timeout_ms: u32) -> Result<bool> {
    let wide = to_wide_null(name);
    let h = unsafe { OpenMutexW(SYNCHRONIZE_ACCESS, 0, wide.as_ptr()) };
    if h.is_null() {
        let err = unsafe { GetLastError() };
        return match err {
            ERROR_FILE_NOT_FOUND => Ok(true),
            ERROR_ACCESS_DENIED => {
                bail!("权限不足，无法核实高权限监听进程是否已退出 (Win32 error 5)")
            }
            other => bail!("等待监听互斥体释放失败 (Win32 error {other})"),
        };
    }
    let wait = unsafe { WaitForSingleObject(h, timeout_ms) };
    match wait {
        WAIT_OBJECT_0 | WAIT_ABANDONED => {
            unsafe {
                let _ = ReleaseMutex(h);
                let _ = CloseHandle(h);
            }
            Ok(true)
        }
        WAIT_TIMEOUT => {
            unsafe {
                let _ = CloseHandle(h);
            }
            Ok(false)
        }
        other => {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = CloseHandle(h);
            }
            bail!("等待监听退出返回异常 (wait=0x{other:x}, err={err})");
        }
    }
}

/// 在持有单实例互斥体后创建/重置命名手动复位停止事件。
pub(super) fn create_and_reset_named_event(name: &str) -> Result<Win32SafeHandle> {
    let wide = to_wide_null(name);
    let h = unsafe { CreateEventW(ptr::null(), 1, 0, wide.as_ptr()) };
    if h.is_null() {
        let err = unsafe { GetLastError() };
        bail!("创建停止事件 {name} 失败 (Win32 error {err})");
    }
    let guard = Win32SafeHandle(h);
    if unsafe { ResetEvent(guard.raw()) } == 0 {
        let err = unsafe { GetLastError() };
        bail!("重置停止事件 {name} 失败 (Win32 error {err})");
    }
    Ok(guard)
}

/// 向正在运行的监听进程发送快速停止信号；返回 `Ok(false)` 表示事件不存在。
pub(super) fn signal_named_event(name: &str) -> Result<bool> {
    let wide = to_wide_null(name);
    let h = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide.as_ptr()) };
    if h.is_null() {
        let err = unsafe { GetLastError() };
        return match err {
            ERROR_FILE_NOT_FOUND => Ok(false),
            ERROR_ACCESS_DENIED => {
                bail!(
                    "权限不足，无法向高权限监听进程发送停止信号，请以相同管理员权限停止 (Win32 error 5)"
                )
            }
            other => bail!("打开停止事件 {name} 失败 (Win32 error {other})"),
        };
    }
    let guard = Win32SafeHandle(h);
    if unsafe { SetEvent(guard.raw()) } == 0 {
        let err = unsafe { GetLastError() };
        bail!("触发停止事件 {name} 失败 (Win32 error {err})");
    }
    Ok(true)
}

/// 页文件支撑的命名共享内存（仅用于监听向 UI/CLI 单向展示状态，零磁盘落盘）。
pub(super) struct SharedMemoryWriter {
    _mapping: Win32SafeHandle,
    view: *mut u8,
    size: usize,
}

impl SharedMemoryWriter {
    pub(super) fn create(name: &str, size: usize) -> Result<Self> {
        let wide = to_wide_null(name);
        let invalid_file = (-1isize) as HANDLE;
        let h = unsafe {
            CreateFileMappingW(
                invalid_file,
                ptr::null(),
                PAGE_READWRITE,
                0,
                size as u32,
                wide.as_ptr(),
            )
        };
        if h.is_null() {
            let err = unsafe { GetLastError() };
            bail!("创建状态共享内存失败 (Win32 error {err})");
        }
        let mapping = Win32SafeHandle(h);
        let view = unsafe { MapViewOfFile(mapping.raw(), FILE_MAP_ALL_ACCESS, 0, 0, size) };
        if view.is_null() {
            let err = unsafe { GetLastError() };
            bail!("映射状态共享内存失败 (Win32 error {err})");
        }
        Ok(Self {
            _mapping: mapping,
            view: view.cast::<u8>(),
            size,
        })
    }

    pub(super) fn as_ptr(&self) -> *mut u8 {
        self.view
    }

    pub(super) fn len(&self) -> usize {
        self.size
    }
}

impl Drop for SharedMemoryWriter {
    fn drop(&mut self) {
        if !self.view.is_null() {
            unsafe {
                let _ = UnmapViewOfFile(self.view.cast());
            }
            self.view = ptr::null_mut();
        }
    }
}

pub(super) struct SharedMemoryReader {
    _mapping: Win32SafeHandle,
    view: *const u8,
    size: usize,
}

impl SharedMemoryReader {
    pub(super) fn open(name: &str, size: usize) -> Option<Self> {
        let wide = to_wide_null(name);
        let h = unsafe { OpenFileMappingW(FILE_MAP_READ, 0, wide.as_ptr()) };
        if h.is_null() {
            return None;
        }
        let mapping = Win32SafeHandle(h);
        let view = unsafe { MapViewOfFile(mapping.raw(), FILE_MAP_READ, 0, 0, size) };
        if view.is_null() {
            return None;
        }
        Some(Self {
            _mapping: mapping,
            view: view.cast::<u8>(),
            size,
        })
    }

    pub(super) fn as_ptr(&self) -> *const u8 {
        self.view
    }

    pub(super) fn len(&self) -> usize {
        self.size
    }
}

impl Drop for SharedMemoryReader {
    fn drop(&mut self) {
        if !self.view.is_null() {
            unsafe {
                let _ = UnmapViewOfFile(self.view.cast_mut().cast());
            }
            self.view = ptr::null();
        }
    }
}

/// 打开待绑定主进程的句柄（`PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE`），
/// 持有期间既可内核级等待退出，又可阻止内核复用该 PID。
pub(super) fn open_bound_main_process(
    pid: u32,
    expected_create_time: u64,
    expected_exe: &Path,
    expected_session: u32,
) -> Result<Win32SafeHandle> {
    let h = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE_ACCESS,
            0,
            pid,
        )
    };
    if h.is_null() {
        let code = unsafe { GetLastError() };
        bail!("打开管家主进程句柄 (PID={pid}) 失败 (Win32 error {code})");
    }
    let handle_wrap = Win32ProcessHandle {
        handle: SafeHandle(h),
        pid,
    };
    if !handle_wrap.is_alive().unwrap_or(false) {
        bail!("管家主进程 (PID={pid}) 已退出");
    }
    let ct = handle_wrap
        .query_create_time_100ns()
        .map_err(|e| anyhow::anyhow!("核实管家主进程启动时间失败：{}", e.describe()))?;
    if ct != expected_create_time || ct == 0 {
        bail!("管家主进程 (PID={pid}) 启动时间发生变化，已拦截 PID 复用");
    }
    let img = handle_wrap
        .query_image_path()
        .map_err(|e| anyhow::anyhow!("核实管家主进程路径失败：{}", e.describe()))?;
    if !super::model::paths_equal_ci(&img, expected_exe) {
        bail!("管家主进程 (PID={pid}) 镜像路径与已登记目录不匹配");
    }
    let sess = handle_wrap
        .query_session_id()
        .map_err(|e| anyhow::anyhow!("核实管家主进程会话失败：{}", e.describe()))?;
    if sess != expected_session {
        bail!("管家主进程 (PID={pid}) 不属于当前会话 S{expected_session}");
    }
    // 移交底层句柄所有权至 Win32SafeHandle，避免重复关闭。
    let raw = handle_wrap.handle.0;
    std::mem::forget(handle_wrap);
    Ok(Win32SafeHandle(raw))
}

/// 读取当前进程自身的 `(pid, create_time_100ns, session_id)`。
pub(super) fn current_process_identity() -> Result<(u32, u64, u32)> {
    let pid = unsafe { GetCurrentProcessId() };
    let mut sess = 0u32;
    if unsafe { ProcessIdToSessionId(pid, &mut sess) } == 0 {
        return Err(std::io::Error::last_os_error()).context("获取当前会话 ID 失败");
    }
    let handle = Win32ProcessHandle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)
        .map_err(|e| anyhow::anyhow!("打开当前进程句柄失败：{}", e.describe()))?;
    let ct = handle
        .query_create_time_100ns()
        .map_err(|e| anyhow::anyhow!("读取当前进程启动时间失败：{}", e.describe()))?;
    Ok((pid, ct, sess))
}

/// 判断进程镜像文件名是否属于受认可的 BetterMiPC 可执行文件名（兼容开发名及待发布带版本号标准名，
/// 如 `BetterMiPC_GUI.exe` / `BetterMiPC_CLI.exe` / `BetterMiPC_GUI_v1.0.7.exe` / `BetterMiPC_CLI_v1.0.7.exe`）。
pub(super) fn is_allowed_watcher_exe_name(file_name: &str, extra_allowed: &[&str]) -> bool {
    if extra_allowed
        .iter()
        .any(|allowed| file_name.eq_ignore_ascii_case(allowed))
    {
        return true;
    }
    let lower = file_name.to_ascii_lowercase();
    if lower == "bettermipc_gui.exe" || lower == "bettermipc_cli.exe" {
        return true;
    }
    if let Some(stem) = lower.strip_suffix(".exe") {
        let ver_suffix = stem
            .strip_prefix("bettermipc_gui_v")
            .or_else(|| stem.strip_prefix("bettermipc_cli_v"));
        if let Some(ver) = ver_suffix {
            return !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        }
    }
    false
}

/// 只读核实给定 `(pid, expected_ct, expected_session)` 确实属于预期 BetterMiPC 可执行文件后，
/// 再返回其真实私有工作集字节数（优先经单进程句柄 O(1) 调用 `K32GetProcessMemoryInfo(EX2)`，
/// 不枚举全系统进程表；仅当旧版 Windows 不支持 EX2 结构时回退 `NtQuerySystemInformation`）。
/// 仅使用最小只读权限，不授予任何特殊权限，严禁仅凭共享内存 PID 操作任意进程。
pub(super) fn query_verified_watcher_private_ws(
    pid: u32,
    expected_ct: u64,
    expected_session: u32,
    extra_allowed_exe_names: &[&str],
) -> Option<u64> {
    if pid == 0 || expected_ct == 0 {
        return None;
    }
    let h = Win32ProcessHandle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    if !h.is_alive().ok()? {
        return None;
    }
    if h.query_create_time_100ns().ok()? != expected_ct {
        return None;
    }
    if h.query_session_id().ok()? != expected_session {
        return None;
    }
    let img = h.query_image_path().ok()?;
    let same_current_exe = std::env::current_exe()
        .ok()
        .is_some_and(|cur| super::model::paths_equal_ci(&img, &cur));
    if !same_current_exe {
        let file_name = img.file_name()?.to_str()?;
        if !is_allowed_watcher_exe_name(file_name, extra_allowed_exe_names) {
            return None;
        }
    }
    // 优先通过单进程句柄读取 PROCESS_MEMORY_COUNTERS_EX2.PrivateWorkingSetSize（O(1)，零全进程枚举）。
    let mut pmc2 = ProcessMemoryCountersEx2 {
        cb: size_of::<ProcessMemoryCountersEx2>() as u32,
        ..Default::default()
    };
    let ok_ex2 = unsafe {
        K32GetProcessMemoryInfo(
            h.handle.0,
            (&mut pmc2 as *mut ProcessMemoryCountersEx2).cast(),
            pmc2.cb,
        )
    };
    if ok_ex2 != 0 && pmc2.private_working_set_size > 0 {
        return Some(pmc2.private_working_set_size as u64);
    }
    lookup_exact_private_ws_for_pid(pid, expected_ct)?.private_working_set_bytes
}

/// 经 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 精确限定子进程仅继承本调用创建的握手管道与 NUL stderr，
/// 彻底杜绝子进程意外继承父进程调用方（如 Python / PowerShell 重定向）的 stdout/stderr 管道，
/// 且全程不修改父进程自身标准句柄属性（严格线程安全）。
pub(super) struct DetachedPipeChild {
    process: Win32SafeHandle,
    pub(super) stdin_w: Option<std::fs::File>,
    pub(super) stdout_r: Option<std::fs::File>,
}

impl DetachedPipeChild {
    pub(super) fn wait_bounded(&self, timeout_ms: u32) -> bool {
        unsafe { WaitForSingleObject(self.process.raw(), timeout_ms) == WAIT_OBJECT_0 }
    }
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub(super) fn spawn_detached_with_explicit_pipes(
    exe: &Path,
    args: &[&str],
) -> Result<DetachedPipeChild> {
    use std::fs::OpenOptions;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};

    const PROC_THREAD_ATTRIBUTE_HANDLE_LIST_VAL: usize = 0x0002_0002;

    struct AttrListGuard {
        _storage: Vec<u64>,
        ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
    }
    impl Drop for AttrListGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    DeleteProcThreadAttributeList(self.ptr);
                }
                self.ptr = ptr::null_mut();
            }
        }
    }

    let create_pipe_pair = || -> Result<(Win32SafeHandle, Win32SafeHandle)> {
        let mut r: HANDLE = ptr::null_mut();
        let mut w: HANDLE = ptr::null_mut();
        if unsafe { CreatePipe(&mut r, &mut w, ptr::null(), 0) } == 0 {
            return Err(std::io::Error::last_os_error()).context("创建握手匿名管道失败");
        }
        Ok((Win32SafeHandle(r), Win32SafeHandle(w)))
    };

    let (child_stdin_r, parent_stdin_w) = create_pipe_pair()?;
    let (parent_stdout_r, child_stdout_w) = create_pipe_pair()?;
    let child_stderr_nul = OpenOptions::new()
        .write(true)
        .open("NUL")
        .context("打开 NUL 句柄作为后台监听标准错误输出失败")?;
    let child_stderr_raw = child_stderr_nul.as_raw_handle() as HANDLE;

    // 仅将子进程专用的 3 个标准句柄设为可继承，父端保持不可继承。
    for h in [child_stdin_r.raw(), child_stdout_w.raw(), child_stderr_raw] {
        if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err(std::io::Error::last_os_error())
                .context("设置后台监听子进程握手句柄可继承标志失败");
        }
    }

    let mut attr_size: usize = 0;
    unsafe {
        let _ = InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
    }
    if attr_size == 0 {
        return Err(std::io::Error::last_os_error()).context("计算进程属性列表大小失败");
    }
    let mut storage = vec![0u64; attr_size.div_ceil(size_of::<u64>())];
    let attr_ptr = storage.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    if unsafe { InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut attr_size) } == 0 {
        return Err(std::io::Error::last_os_error()).context("初始化进程属性列表失败");
    }
    let attr_guard = AttrListGuard {
        _storage: storage,
        ptr: attr_ptr,
    };

    let mut inherit_handles: [HANDLE; 3] =
        [child_stdin_r.raw(), child_stdout_w.raw(), child_stderr_raw];
    if unsafe {
        UpdateProcThreadAttribute(
            attr_guard.ptr,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST_VAL,
            inherit_handles.as_mut_ptr().cast(),
            size_of::<[HANDLE; 3]>(),
            ptr::null_mut(),
            ptr::null(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error())
            .context("设置 PROC_THREAD_ATTRIBUTE_HANDLE_LIST 失败");
    }

    let mut si_ex: STARTUPINFOEXW = unsafe { zeroed() };
    si_ex.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si_ex.StartupInfo.hStdInput = child_stdin_r.raw();
    si_ex.StartupInfo.hStdOutput = child_stdout_w.raw();
    si_ex.StartupInfo.hStdError = child_stderr_raw;
    si_ex.lpAttributeList = attr_guard.ptr;

    let exe_str = exe.to_string_lossy();
    let mut cmd_parts = vec![quote_win_arg(&exe_str)];
    for &a in args {
        cmd_parts.push(quote_win_arg(a));
    }
    let exe_wide = to_wide_null(&exe_str);
    let mut cmdline_wide = to_wide_null(&cmd_parts.join(" "));
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

    let ok = unsafe {
        CreateProcessW(
            exe_wide.as_ptr(),
            cmdline_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            ptr::null(),
            ptr::null(),
            &si_ex.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error())
            .context("以隔离句柄列表启动独立后台自动回收监听进程失败");
    }

    // 立即关闭子进程端句柄与线程句柄，仅保留父进程端握手读写管道与进程句柄。
    drop(attr_guard);
    drop(child_stdin_r);
    drop(child_stdout_w);
    drop(child_stderr_nul);
    if !pi.hThread.is_null() {
        unsafe {
            let _ = CloseHandle(pi.hThread);
        }
    }

    let stdin_raw = parent_stdin_w.raw();
    std::mem::forget(parent_stdin_w);
    let stdout_raw = parent_stdout_r.raw();
    std::mem::forget(parent_stdout_r);

    let stdin_file = unsafe { std::fs::File::from_raw_handle(stdin_raw.cast()) };
    let stdout_file = unsafe { std::fs::File::from_raw_handle(stdout_raw.cast()) };
    Ok(DetachedPipeChild {
        process: Win32SafeHandle(pi.hProcess),
        stdin_w: Some(stdin_file),
        stdout_r: Some(stdout_file),
    })
}

std::thread_local! {
    static WIN_EVENT_PENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

unsafe extern "system" fn win_event_callback(
    _hook: *mut c_void,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    id_child: i32,
    _id_event_thread: u32,
    _dwms_event_time: u32,
) {
    let is_minimize = event == EVENT_SYSTEM_MINIMIZESTART || event == EVENT_SYSTEM_MINIMIZEEND;
    if hwnd.is_null() {
        return;
    }
    if !is_minimize && (id_object != OBJID_WINDOW || id_child != CHILDID_SELF) {
        return;
    }
    WIN_EVENT_PENDING.with(|flag| flag.set(true));
}

pub(super) struct WinEventHooks {
    hooks: Vec<*mut c_void>,
}

impl WinEventHooks {
    /// 仅向指定 `target_pid` 安装无 DLL 注入的 `WINEVENT_OUTOFCONTEXT` 窗口生命周期事件钩子。
    pub(super) fn install_for_pid(target_pid: u32) -> Result<Self> {
        let ranges = [
            (EVENT_OBJECT_CREATE, EVENT_OBJECT_HIDE),
            (EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MINIMIZEEND),
            (EVENT_OBJECT_CLOAKED, EVENT_OBJECT_UNCLOAKED),
        ];
        let mut guard = Self {
            hooks: Vec::with_capacity(ranges.len()),
        };
        WIN_EVENT_PENDING.with(|flag| flag.set(false));
        for (min_ev, max_ev) in ranges {
            let h = unsafe {
                SetWinEventHook(
                    min_ev,
                    max_ev,
                    ptr::null_mut(),
                    win_event_callback,
                    target_pid,
                    0,
                    WINEVENT_OUTOFCONTEXT,
                )
            };
            if h.is_null() {
                bail!(
                    "安装 WinEvent 窗口监听钩子 (0x{min_ev:04x}..0x{max_ev:04x}) 失败，无法启用事件驱动监听"
                );
            }
            guard.hooks.push(h);
        }
        Ok(guard)
    }
}

impl Drop for WinEventHooks {
    fn drop(&mut self) {
        for h in self.hooks.drain(..) {
            if !h.is_null() {
                unsafe {
                    let _ = UnhookWinEvent(h);
                }
            }
        }
        WIN_EVENT_PENDING.with(|flag| flag.set(false));
    }
}

/// 清空当前线程待处理 Win32 消息并消费已合并的 WinEvent 标记。
pub(super) fn drain_win_events() -> bool {
    let mut msg: MSG = unsafe { zeroed() };
    while unsafe { PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
        unsafe {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
    }
    WIN_EVENT_PENDING.with(|flag| flag.replace(false))
}

/// 等待目标主进程句柄、停止事件、Win32 窗口事件或精确超时（空闲态 `timeout_ms = WAIT_INFINITE` 零轮询）。
pub(super) enum WaitWake {
    BoundProcessExited,
    StopSignaled,
    WindowMessage,
    Timeout,
}

pub(super) fn wait_for_watcher_wake(
    bound_proc: &Win32SafeHandle,
    stop_event: &Win32SafeHandle,
    timeout_ms: u32,
) -> Result<WaitWake> {
    let handles = [bound_proc.raw(), stop_event.raw()];
    let res = unsafe {
        MsgWaitForMultipleObjectsEx(
            handles.len() as u32,
            handles.as_ptr(),
            timeout_ms,
            QS_ALLINPUT,
            MWMO_INPUTAVAILABLE,
        )
    };
    match res {
        WAIT_OBJECT_0 => Ok(WaitWake::BoundProcessExited),
        x if x == WAIT_OBJECT_0 + 1 => Ok(WaitWake::StopSignaled),
        x if x == WAIT_OBJECT_0 + 2 => Ok(WaitWake::WindowMessage),
        WAIT_TIMEOUT => Ok(WaitWake::Timeout),
        _ => {
            let err = unsafe { GetLastError() };
            bail!("MsgWaitForMultipleObjectsEx 等待失败 (res=0x{res:x}, err={err})");
        }
    }
}
