//! 不可变 `.orig.bak` 备份、同卷原子替换写入、跨进程操作互斥锁、隔离保险箱 ACL 加固与安全路径校验。

use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

pub const BACKUP_SUFFIX: &str = ".orig.bak";
pub const VAULT_DIR_NAME: &str = "_bettermipc_vault";
const LEGACY_VAULT_DIR_NAME: &str = "_mipcm_slimmer_vault";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn in_process_locks() -> &'static Mutex<HashSet<String>> {
    static LOCKS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn lock_key_for(version_dir: &Path) -> String {
    let norm = fs::canonicalize(version_dir)
        .unwrap_or_else(|_| version_dir.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    format!("BetterMiPC_OpLock_{:016x}", fnv1a_64(norm.as_bytes()))
}

/// 跨进程 + 进程内排他操作锁（GUI 与 CLI 的 Apply / Revert / Purge 共用，防止并发修改同一目录）。
pub struct OperationLock {
    key: String,
    #[cfg(windows)]
    handle: *mut core::ffi::c_void,
}

// Windows Mutex HANDLE 跨线程仅由持有者释放；OperationLock 仅在单线程作用域持有。
unsafe impl Send for OperationLock {}

impl OperationLock {
    pub fn acquire(version_dir: &Path) -> Result<Self> {
        let key = lock_key_for(version_dir);
        {
            let mut set = in_process_locks().lock().unwrap();
            if !set.insert(key.clone()) {
                bail!("已有另一个 BetterMiPC 操作正在处理目录 {}，请等待其完成后再试", version_dir.display());
            }
        }

        #[cfg(windows)]
        {
            match acquire_windows_mutex(&key) {
                Ok(handle) => Ok(Self { key, handle }),
                Err(err) => {
                    in_process_locks().lock().unwrap().remove(&key);
                    Err(err)
                }
            }
        }

        #[cfg(not(windows))]
        {
            Ok(Self { key })
        }
    }
}

impl Drop for OperationLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.handle.is_null() {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn ReleaseMutex(h_mutex: *mut core::ffi::c_void) -> i32;
                fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
            }
            unsafe {
                let _ = ReleaseMutex(self.handle);
                let _ = CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
        in_process_locks().lock().unwrap().remove(&self.key);
    }
}

#[cfg(windows)]
fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn acquire_windows_mutex(key: &str) -> Result<*mut core::ffi::c_void> {
    use std::ffi::OsStr;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(
            lp_mutex_attributes: *const core::ffi::c_void,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn WaitForSingleObject(h_handle: *mut core::ffi::c_void, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }

    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_ABANDONED: u32 = 0x0000_0080;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const ERROR_ACCESS_DENIED: u32 = 5;

    let candidates = [format!("Global\\{key}"), format!("Local\\{key}")];
    let mut handle = std::ptr::null_mut();
    let mut last_err = 0u32;

    for name in &candidates {
        let wide = to_wide_null(OsStr::new(name));
        handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
        if !handle.is_null() {
            break;
        }
        last_err = unsafe { GetLastError() };
        if last_err != ERROR_ACCESS_DENIED {
            break;
        }
    }

    if handle.is_null() {
        bail!("创建跨进程互斥锁失败 (Win32 error {last_err})");
    }

    let wait = unsafe { WaitForSingleObject(handle, 0) };
    match wait {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(handle),
        WAIT_TIMEOUT => {
            unsafe {
                let _ = CloseHandle(handle);
            }
            bail!("已有另一个 BetterMiPC (GUI/CLI) 实例正在执行操作，请等待其完成后再试")
        }
        other => {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = CloseHandle(handle);
            }
            bail!("获取跨进程互斥锁失败 (wait=0x{other:x}, err={err})")
        }
    }
}

/// 拒绝符号链接与 NTFS 重解析点（目录联接 / 挂载点），防止提权路径劫持。
pub fn ensure_no_reparse_point(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("安全护栏拦截：拒绝操作符号链接 {}", path.display());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| format!("读取路径元数据失败: {}", path.display()));
        }
    }

    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
        }
        const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

        let wide = to_wide_null(path.as_os_str());
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!(
                "安全护栏拦截：检测到 NTFS 重解析点/目录联接 {}",
                path.display()
            );
        }
    }

    Ok(())
}

/// 校验相对路径安全：拒绝绝对路径、盘符前缀、根目录与 `..` 目录穿越。
pub fn ensure_safe_relative_path(rel: &str) -> Result<PathBuf> {
    if rel.trim().is_empty() {
        bail!("非法路径：相对路径不能为空");
    }
    if rel.contains('\0') {
        bail!("非法路径：包含 NUL 字节");
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s.contains(':') || s.chars().any(|c| c.is_control()) {
                    bail!("非法路径片段: {rel}");
                }
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("安全护栏拦截：禁止路径穿越或绝对路径 ({rel})");
            }
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("非法路径：不包含有效路径片段 ({rel})");
    }
    Ok(clean)
}

/// 校验单层目录/文件名（用于旧版本目录名等，仅允许单个正常路径片段）。
pub fn ensure_safe_single_name(name: &str) -> Result<PathBuf> {
    let clean = ensure_safe_relative_path(name)?;
    if clean.components().count() != 1 {
        bail!("安全护栏拦截：预期单层名称，但收到多级路径 ({name})");
    }
    Ok(clean)
}

/// 在 `base` 目录下安全拼接相对路径，并逐级检查已存在路径段不含符号链接或 NTFS 重解析点。
pub fn safe_join_under(base: &Path, rel: &str) -> Result<PathBuf> {
    let clean = ensure_safe_relative_path(rel)?;
    ensure_no_reparse_point(base)?;
    let mut cur = base.to_path_buf();
    for comp in clean.components() {
        cur.push(comp);
        if cur.exists() || fs::symlink_metadata(&cur).is_ok() {
            ensure_no_reparse_point(&cur)?;
        }
    }
    Ok(cur)
}

/// 确保隔离保险箱目录存在、非重解析点，并在管理员权限下加固 DACL 仅允许 SYSTEM 与 Administrators 完全控制。
pub fn ensure_trusted_vault_dir(vault_root: &Path) -> Result<()> {
    if let Some(parent) = vault_root.parent() {
        ensure_no_reparse_point(parent)?;
    }
    ensure_no_reparse_point(vault_root)?;
    fs::create_dir_all(vault_root)
        .with_context(|| format!("创建隔离保险箱目录失败: {}", vault_root.display()))?;
    ensure_no_reparse_point(vault_root)?;

    #[cfg(windows)]
    if crate::elevate::is_elevated() {
        harden_dir_acl_admin_only(vault_root)?;
    }

    Ok(())
}

#[cfg(windows)]
fn harden_dir_acl_admin_only(dir: &Path) -> Result<()> {
    use std::ffi::OsStr;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut core::ffi::c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut core::ffi::c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut core::ffi::c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut core::ffi::c_void,
            psid_group: *mut core::ffi::c_void,
            p_dacl: *mut core::ffi::c_void,
            p_sacl: *mut core::ffi::c_void,
        ) -> u32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn GetLastError() -> u32;
    }

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    // 受保护 DACL：仅允许 SYSTEM (SY) 与 Builtin Administrators (BA) 完全控制并向下继承
    let sddl = to_wide_null(OsStr::new("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        let err = unsafe { GetLastError() };
        bail!("构造保险箱安全描述符失败 (Win32 error {err})");
    }

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut p_dacl: *mut core::ffi::c_void = std::ptr::null_mut();
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted)
    };
    if got_dacl == 0 || dacl_present == 0 || p_dacl.is_null() {
        unsafe {
            let _ = LocalFree(sd);
        }
        bail!("解析保险箱 DACL 失败");
    }

    let path_w = to_wide_null(dir.as_os_str());
    let status = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_dacl,
            std::ptr::null_mut(),
        )
    };
    unsafe {
        let _ = LocalFree(sd);
    }
    if status != 0 {
        bail!(
            "加固保险箱目录 ACL 失败 (Win32 error {status}): {}",
            dir.display()
        );
    }
    Ok(())
}

pub fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(BACKUP_SUFFIX);
    PathBuf::from(os)
}

/// 首次修改前创建不可变 `.orig.bak` 副本；若已存在则保留首次备份绝不覆盖。
pub fn ensure_backup(path: &Path) -> Result<PathBuf> {
    ensure_no_reparse_point(path)?;
    let bak = backup_path(path);
    ensure_no_reparse_point(&bak)?;
    if !bak.exists() {
        fs::copy(path, &bak)
            .with_context(|| format!("创建原始备份失败: {} -> {}", path.display(), bak.display()))?;
    }
    Ok(bak)
}

/// 读取干净的原始基线字节（优先读 `.orig.bak`，不存在则先创建备份再读）。
pub fn read_clean_baseline(path: &Path) -> Result<Vec<u8>> {
    let bak = ensure_backup(path)?;
    fs::read(&bak).with_context(|| format!("读取原始基线备份失败: {}", bak.display()))
}

/// 从 `.orig.bak` 还原文件并移除 `.orig.bak`；若不存在备份则返回 `Ok(false)`。
pub fn restore_backup_if_exists(path: &Path) -> Result<bool> {
    let bak = backup_path(path);
    if !bak.exists() {
        return Ok(false);
    }
    ensure_no_reparse_point(&bak)?;
    let bytes = fs::read(&bak).with_context(|| format!("读取备份失败: {}", bak.display()))?;
    write_file_atomic(path, &bytes)?;
    let _ = fs::remove_file(&bak);
    Ok(true)
}

/// 同目录临时文件 + 刷盘 + 同卷原子覆盖替换写入（Windows 下使用 `ReplaceFileW` / `MoveFileExW`）。
/// 绝不先删旧目标文件，替换失败时原有文件内容完整保留且可读。
pub fn write_file_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("路径缺少父目录: {}", path.display()))?;
    ensure_no_reparse_point(parent)?;
    fs::create_dir_all(parent)?;
    ensure_no_reparse_point(parent)?;
    ensure_no_reparse_point(path)?;

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.{seq}.bettermipc.tmp", std::process::id()));
    let tmp_path = PathBuf::from(tmp);

    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("创建临时文件失败: {}", tmp_path.display()))?;
        f.write_all(data)
            .with_context(|| format!("写入临时文件失败: {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("刷盘临时文件失败: {}", tmp_path.display()))?;
    }

    let replace_res = replace_file_same_volume(&tmp_path, path);
    if let Err(err) = replace_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(windows)]
fn replace_file_same_volume(tmp_path: &Path, dst_path: &Path) -> Result<()> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ReplaceFileW(
            lp_replaced_file_name: *const u16,
            lp_replacement_file_name: *const u16,
            lp_backup_file_name: *const u16,
            dw_replace_flags: u32,
            lp_exclude: *mut core::ffi::c_void,
            lp_reserved: *mut core::ffi::c_void,
        ) -> i32;
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
        fn GetLastError() -> u32;
    }

    const REPLACEFILE_WRITE_THROUGH: u32 = 0x0000_0001;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    const ERROR_FILE_NOT_FOUND: u32 = 2;

    let tmp_w = to_wide_null(tmp_path.as_os_str());
    let dst_w = to_wide_null(dst_path.as_os_str());

    if dst_path.exists() {
        let ok = unsafe {
            ReplaceFileW(
                dst_w.as_ptr(),
                tmp_w.as_ptr(),
                std::ptr::null(),
                REPLACEFILE_WRITE_THROUGH,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err != ERROR_FILE_NOT_FOUND {
            bail!(
                "原子替换目标文件失败（原文件保持完好，Win32 error {err}）: {}",
                dst_path.display()
            );
        }
    }

    let moved = unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        let err = unsafe { GetLastError() };
        bail!(
            "写入目标文件失败（Win32 error {err}）: {} -> {}",
            tmp_path.display(),
            dst_path.display()
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace_file_same_volume(tmp_path: &Path, dst_path: &Path) -> Result<()> {
    fs::rename(tmp_path, dst_path)
        .with_context(|| format!("原子替换失败: {} -> {}", tmp_path.display(), dst_path.display()))
}

/// 隔离保险箱根目录：放在产品安装根目录同级的 `_bettermipc_vault`（若存在历史旧版 `_mipcm_slimmer_vault` 则自动兼容沿用），
/// 即使在 B2 物理永久移除模式下，也保留可还原副本（直到用户主动清空保险箱）。
pub fn vault_root_for(version_dir: &Path) -> PathBuf {
    let base = version_dir.parent().unwrap_or(version_dir);
    let current = base.join(VAULT_DIR_NAME);
    if !current.exists() {
        let legacy = base.join(LEGACY_VAULT_DIR_NAME);
        if legacy.exists() {
            return legacy;
        }
    }
    current
}

/// 递归复制文件或目录（拒绝符号链接与重解析点）。
pub fn copy_path_recursive(src: &Path, dst: &Path) -> Result<()> {
    ensure_no_reparse_point(src)?;
    if src.is_dir() {
        ensure_no_reparse_point(dst)?;
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_path_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        if let Some(parent) = dst.parent() {
            ensure_no_reparse_point(parent)?;
            fs::create_dir_all(parent)?;
        }
        ensure_no_reparse_point(dst)?;
        fs::copy(src, dst)
            .with_context(|| format!("复制失败: {} -> {}", src.display(), dst.display()))?;
    }
    Ok(())
}

/// 将目标文件或目录移动到隔离保险箱（保留相对路径），便于随时无损还原。
pub fn move_to_vault(src: &Path, vault_dst: &Path) -> Result<bool> {
    if !src.exists() {
        return Ok(false);
    }
    ensure_no_reparse_point(src)?;
    if let Some(parent) = vault_dst.parent() {
        ensure_no_reparse_point(parent)?;
        fs::create_dir_all(parent)?;
    }
    ensure_no_reparse_point(vault_dst)?;
    if !vault_dst.exists() {
        if fs::rename(src, vault_dst).is_ok() {
            return Ok(true);
        }
        copy_path_recursive(src, vault_dst)?;
    }
    if src.is_dir() {
        fs::remove_dir_all(src)
            .with_context(|| format!("移除原目录失败: {}", src.display()))?;
    } else {
        fs::remove_file(src)
            .with_context(|| format!("移除原文件失败: {}", src.display()))?;
    }
    Ok(true)
}

/// 从隔离保险箱还原文件或目录到原位置（拒绝重解析点，单文件优先原子覆盖替换）。
pub fn restore_from_vault(vault_src: &Path, dst: &Path) -> Result<bool> {
    if !vault_src.exists() {
        return Ok(false);
    }
    ensure_no_reparse_point(vault_src)?;
    if let Some(parent) = dst.parent() {
        ensure_no_reparse_point(parent)?;
        fs::create_dir_all(parent)?;
    }
    ensure_no_reparse_point(dst)?;

    if vault_src.is_file() {
        if dst.exists() {
            let bytes = fs::read(vault_src)
                .with_context(|| format!("读取保险箱文件失败: {}", vault_src.display()))?;
            write_file_atomic(dst, &bytes)?;
            fs::remove_file(vault_src)?;
            return Ok(true);
        }
        if fs::rename(vault_src, dst).is_ok() {
            return Ok(true);
        }
        copy_path_recursive(vault_src, dst)?;
        fs::remove_file(vault_src)?;
        return Ok(true);
    }

    // 目录还原
    if dst.exists() {
        if dst.is_dir() {
            fs::remove_dir_all(dst)?;
        } else {
            fs::remove_file(dst)?;
        }
    }
    if fs::rename(vault_src, dst).is_ok() {
        return Ok(true);
    }
    copy_path_recursive(vault_src, dst)?;
    fs::remove_dir_all(vault_src)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "bettermipc_backup_test_{}_{}",
            tag,
            std::process::id()
        ));
        if p.exists() {
            let _ = fs::remove_dir_all(&p);
        }
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn test_write_file_atomic_keeps_original_intact_on_replace_failure() {
        let dir = temp_dir("atomic_fail");
        let target = dir.join("state.json");
        write_file_atomic(&target, br#"{"version":1,"intact":true}"#).unwrap();

        // 在目标文件被独占打开（模拟占用导致替换失败）时，替换必须失败且原文件内容保持完好可读
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let locked = OpenOptions::new()
                .read(true)
                .share_mode(1) // FILE_SHARE_READ only (blocks write/delete/replace)
                .open(&target)
                .unwrap();

            let err = write_file_atomic(&target, br#"{"version":2}"#);
            assert!(err.is_err(), "占用中的目标文件应拒绝覆盖替换");

            // 原文件必须完好无损且仍然可读
            assert_eq!(
                fs::read_to_string(&target).unwrap(),
                r#"{"version":1,"intact":true}"#
            );
            drop(locked);
        }

        // 释放占用后再次写入应原子覆盖成功
        write_file_atomic(&target, br#"{"version":2,"updated":true}"#).unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            r#"{"version":2,"updated":true}"#
        );

        // 确认无残留 .bettermipc.tmp 临时文件
        let leftover: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".bettermipc.tmp"))
            .collect();
        assert!(leftover.is_empty(), "不应残留临时文件: {leftover:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_operation_lock_rejects_concurrent_acquisition_and_releases_on_drop() {
        let dir = temp_dir("op_lock");
        let lock1 = OperationLock::acquire(&dir).unwrap();
        let err = OperationLock::acquire(&dir).err().expect("重复获取锁应失败");
        assert!(format!("{err:#}").contains("正在处理"));
        drop(lock1);

        // 释放后可重新获取
        let _lock2 = OperationLock::acquire(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_safe_relative_path_rejects_traversal_and_absolute_paths() {
        assert!(ensure_safe_relative_path(r"Plugins\PluginJunkCleaner.dll").is_ok());
        assert!(ensure_safe_relative_path(r"..\Windows\System32\cmd.exe").is_err());
        assert!(ensure_safe_relative_path(r"Plugins\..\..\evil.dll").is_err());
        assert!(ensure_safe_relative_path(r"C:\Windows\System32\cmd.exe").is_err());
        assert!(ensure_safe_relative_path(r"\leading\slash").is_err());
        assert!(ensure_safe_relative_path("").is_err());
        assert!(ensure_safe_single_name("5.3.2.401").is_ok());
        assert!(ensure_safe_single_name(r"a\b").is_err());
        assert!(ensure_safe_single_name("..").is_err());
    }
}
