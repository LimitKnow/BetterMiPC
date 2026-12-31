//! 不可变 `.orig.bak` 备份、同卷原子替换写入、跨进程操作互斥锁、隔离保险箱 ACL 加固与安全路径校验。

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

pub const BACKUP_SUFFIX: &str = ".orig.bak";
pub const VAULT_DIR_NAME: &str = "_bettermipc_vault";
pub(crate) const UPGRADE_HISTORY: &str = "_bettermipc_upgrades";
pub(crate) const LEGACY_VAULT_DIR_NAME: &str = "_mipcm_slimmer_vault";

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

fn normalize_vault_lock_path(version_dir: &Path) -> PathBuf {
    // 切换到新版独立保险箱前后，所有版本仍共用同一把锁。
    let vault = shared_vault_for(version_dir);
    if vault.exists() {
        return fs::canonicalize(&vault).unwrap_or(vault);
    }
    if let (Some(parent), Some(name)) = (vault.parent(), vault.file_name()) {
        let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        return canon_parent.join(name);
    }
    vault
}

fn lock_key_for(version_dir: &Path) -> String {
    let norm = normalize_vault_lock_path(version_dir)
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

impl OperationLock {
    pub fn acquire(version_dir: &Path) -> Result<Self> {
        ensure_live_target(version_dir)?;
        Self::acquire_key(lock_key_for(version_dir), false)
    }

    /// 不同安装目录和登录守护共享系统服务，无法获取全局互斥锁时必须停止。
    pub fn acquire_system() -> Result<Self> {
        Self::acquire_key("BetterMiPC_ContinuityLogonGuard".to_owned(), true)
    }

    /// 供运行时回收（手动/自动）使用的严格非阻塞互斥锁：
    /// 不降级绕过 `Global\` 的权限拒绝（若高权限 Apply/Revert 正在持有 `Global\` 锁，低权限必须视为忙碌）。
    pub fn acquire_for_runtime_strict(version_dir: &Path) -> Result<Self> {
        ensure_live_target(version_dir)?;
        Self::acquire_key(lock_key_for(version_dir), true)
    }

    fn acquire_key(key: String, system: bool) -> Result<Self> {
        {
            let mut set = in_process_locks().lock().unwrap();
            if !set.insert(key.clone()) {
                bail!("已有另一个 BetterMiPC 操作正在处理相同资源，请等待其完成后再试");
            }
        }

        #[cfg(windows)]
        {
            match acquire_windows_mutex(&key, system) {
                Ok(handle) => Ok(Self { key, handle }),
                Err(err) => {
                    in_process_locks().lock().unwrap().remove(&key);
                    Err(err)
                }
            }
        }

        #[cfg(not(windows))]
        {
            let _ = system;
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
fn acquire_windows_mutex(key: &str, system: bool) -> Result<*mut core::ffi::c_void> {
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
        if system || last_err != ERROR_ACCESS_DENIED {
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

/// 快照和保险箱中也可能有形似安装目录的文件夹，不允许把它们作为工作副本。
pub(crate) fn ensure_live_target(dir: &Path) -> Result<()> {
    let reserved = |path: &Path| {
        path.components().any(|part| {
            let name = part.as_os_str().to_string_lossy();
            name.eq_ignore_ascii_case(UPGRADE_HISTORY)
                || name.eq_ignore_ascii_case(VAULT_DIR_NAME)
                || name.eq_ignore_ascii_case(LEGACY_VAULT_DIR_NAME)
                || name.to_ascii_lowercase().starts_with("_bettermipc_vault_")
        })
    };
    if reserved(dir) || fs::canonicalize(dir).is_ok_and(|path| reserved(&path)) {
        bail!("归档与保险箱只用于保存备份，不能选作操作目录");
    }
    Ok(())
}

/// 拒绝符号链接与 NTFS 重解析点（目录联接 / 挂载点），防止提权路径劫持。
pub fn ensure_no_reparse_point(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("安全护栏拦截：拒绝操作符号链接 {}", path.display());
            }
            #[cfg(windows)]
            {
                // 直接复用不跟随链接的元数据，长归档路径也不依赖第二次 Win32 查询成功。
                use std::os::windows::fs::MetadataExt;
                use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    bail!(
                        "安全护栏拦截：检测到 NTFS 重解析点/目录联接 {}",
                        path.display()
                    );
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| format!("读取路径元数据失败: {}", path.display()));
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

/// 清除从隔离保险箱同卷移回的受保护 DACL（`D:P`），恢复目标父目录的标准继承权限。
#[cfg(windows)]
pub(crate) fn reset_dacl_to_inherit_recursive(path: &Path) -> Result<()> {
    use windows_sys::Win32::Security::{
        ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, InitializeAcl,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    };

    #[link(name = "advapi32")]
    unsafe extern "system" {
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

    const SE_FILE_OBJECT: u32 = 1;
    const ERROR_ACCESS_DENIED: u32 = 5;

    let mut empty_acl: ACL = unsafe { std::mem::zeroed() };
    let init_ok = unsafe {
        InitializeAcl(
            &mut empty_acl,
            std::mem::size_of::<ACL>() as u32,
            ACL_REVISION,
        )
    };
    if init_ok == 0 {
        bail!("初始化空 ACL 结构失败");
    }

    fn walk_reset(node: &Path, empty_acl: &mut ACL) -> Result<()> {
        ensure_no_reparse_point(node)?;
        let meta = match fs::symlink_metadata(node) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(e).with_context(|| format!("读取路径元数据失败: {}", node.display()));
            }
        };

        let path_w = to_wide_null(node.as_os_str());
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                (empty_acl as *mut ACL).cast(),
                std::ptr::null_mut(),
            )
        };
        if status == ERROR_ACCESS_DENIED && !crate::elevate::is_elevated() {
            return Ok(());
        }
        if status != 0 {
            bail!(
                "恢复目标继承权限失败 (Win32 error {status}): {}。请以管理员运行: icacls \"{}\" /reset /T",
                node.display(),
                node.display()
            );
        }

        if meta.is_dir() {
            for entry in fs::read_dir(node)
                .with_context(|| format!("枚举恢复目录失败: {}", node.display()))?
            {
                let entry = entry?;
                walk_reset(&entry.path(), empty_acl)?;
            }
        }
        Ok(())
    }

    walk_reset(path, &mut empty_acl)
}

#[cfg(not(windows))]
pub(crate) fn reset_dacl_to_inherit_recursive(_path: &Path) -> Result<()> {
    Ok(())
}

pub fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(BACKUP_SUFFIX);
    PathBuf::from(os)
}

/// 首次备份先在同目录写完、刷盘并逐字节校验，再以不允许覆盖的方式发布。
pub fn create_file_atomic(path: &Path, data: &[u8]) -> Result<()> {
    write_staged(path, data, true)
}

/// 同目录临时文件 + 刷盘 + 同卷原子覆盖替换写入（Windows 下使用 `ReplaceFileW` / `MoveFileExW`）。
/// 不先删除目标。若短时占用，仅在文件内容不变时有限重试。
pub fn write_file_atomic(path: &Path, data: &[u8]) -> Result<()> {
    write_staged(path, data, false)
}

fn write_staged(path: &Path, data: &[u8], create_only: bool) -> Result<()> {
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

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("创建临时文件失败: {}", tmp_path.display()))?;
    let publish = (|| -> Result<()> {
        f.write_all(data)
            .with_context(|| format!("写入临时文件失败: {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("刷盘临时文件失败: {}", tmp_path.display()))?;
        drop(f);
        if create_only {
            if fs::read(&tmp_path)? != data {
                bail!("暂存文件校验失败: {}", path.display());
            }
            #[cfg(windows)]
            {
                // MoveFileW 不带 REPLACE_EXISTING，目标已存在时绝不覆盖。
                #[link(name = "kernel32")]
                unsafe extern "system" {
                    fn MoveFileW(existing: *const u16, new: *const u16) -> i32;
                }
                let from = to_wide_null(tmp_path.as_os_str());
                let to = to_wide_null(path.as_os_str());
                if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
            #[cfg(not(windows))]
            {
                fs::hard_link(&tmp_path, path)?;
                fs::remove_file(&tmp_path)?;
            }
            Ok(())
        } else {
            replace_file_same_volume(&tmp_path, path)
        }
    })();
    if publish.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    publish.with_context(|| format!("提交文件失败: {}", path.display()))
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
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    const ERROR_UNABLE_TO_REMOVE_REPLACED: u32 = 1175;

    let tmp_w = to_wide_null(tmp_path.as_os_str());
    let dst_w = to_wide_null(dst_path.as_os_str());

    if dst_path.try_exists()? {
        let original = fs::read(dst_path)?;
        let mut delays = [10, 25, 50, 100, 200].into_iter();
        loop {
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
            if matches!(err, 32 | 33 | ERROR_UNABLE_TO_REMOVE_REPLACED)
                && let Some(delay) = delays.next()
            {
                std::thread::sleep(std::time::Duration::from_millis(delay));
                ensure_no_reparse_point(dst_path)?;
                ensure_no_reparse_point(tmp_path)?;
                if fs::read(dst_path)? == original && tmp_path.is_file() {
                    continue;
                }
            }
            bail!(
                "原子替换目标文件失败或文件已变化（Win32 error {err}），请核对文件后重试: {}",
                dst_path.display()
            );
        }
    }

    let moved = unsafe { MoveFileExW(tmp_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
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
    fs::rename(tmp_path, dst_path).with_context(|| {
        format!(
            "原子替换失败: {} -> {}",
            tmp_path.display(),
            dst_path.display()
        )
    })
}

/// 隔离保险箱根目录：放在产品安装根目录同级的 `_bettermipc_vault`（若存在历史旧版 `_mipcm_slimmer_vault` 则自动兼容沿用），
/// 即使在 B2 物理永久移除模式下，也保留可还原副本（直到用户主动清空保险箱）。
pub(crate) fn shared_vault_for(version_dir: &Path) -> PathBuf {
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

pub(crate) fn isolated_vault_for(version_dir: &Path) -> PathBuf {
    let ver = version_dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| super::process::is_supported_version(s))
        .unwrap_or(super::process::VERSION_60247);
    version_dir
        .parent()
        .unwrap_or(version_dir)
        .join(format!("{VAULT_DIR_NAME}_{ver}"))
}

/// 仅升级助手在复核后原子发布独立目录。目录存在但不可读时禁止回落至旧保险箱。
pub fn vault_root_for(version_dir: &Path) -> PathBuf {
    if let Some(ver) = version_dir.file_name().and_then(|s| s.to_str())
        && super::process::is_supported_version(ver)
        && ver != super::process::VERSION_60039
    {
        let isolated = isolated_vault_for(version_dir);
        if !matches!(fs::symlink_metadata(&isolated), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return isolated;
        }
    }
    shared_vault_for(version_dir)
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

/// 判断两个文件字节内容是否完全一致（分块流式读取，避免大文件占满内存）。
pub(crate) fn files_byte_equal(a: &Path, b: &Path) -> Result<bool> {
    let meta_a = fs::symlink_metadata(a)?;
    let meta_b = fs::symlink_metadata(b)?;
    if !meta_a.is_file() || !meta_b.is_file() || meta_a.len() != meta_b.len() {
        return Ok(false);
    }
    let mut fa = OpenOptions::new().read(true).open(a)?;
    let mut fb = OpenOptions::new().read(true).open(b)?;
    let mut buf_a = [0_u8; 64 * 1024];
    let mut buf_b = [0_u8; 64 * 1024];
    loop {
        let na = fa.read(&mut buf_a)?;
        if na == 0 {
            let mut extra = [0_u8; 1];
            return Ok(fb.read(&mut extra)? == 0);
        }
        let mut read_b = 0usize;
        while read_b < na {
            let chunk = fb.read(&mut buf_b[read_b..na])?;
            if chunk == 0 {
                return Ok(false);
            }
            read_b += chunk;
        }
        if buf_a[..na] != buf_b[..na] {
            return Ok(false);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TreeEntryKind {
    Dir,
    File,
}

fn collect_tree_entries(root: &Path) -> Result<BTreeMap<String, (TreeEntryKind, PathBuf)>> {
    fn walk(
        base: &Path,
        prefix: &str,
        out: &mut BTreeMap<String, (TreeEntryKind, PathBuf)>,
    ) -> Result<()> {
        for entry in fs::read_dir(base)? {
            let entry = entry?;
            let path = entry.path();
            ensure_no_reparse_point(&path)?;
            let name = entry.file_name().to_string_lossy().to_string();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                out.insert(rel.clone(), (TreeEntryKind::Dir, path.clone()));
                walk(&path, &rel, out)?;
            } else if meta.is_file() {
                out.insert(rel, (TreeEntryKind::File, path));
            } else {
                bail!(
                    "安全护栏拦截：不支持的非标准文件系统对象 {}",
                    path.display()
                );
            }
        }
        Ok(())
    }

    ensure_no_reparse_point(root)?;
    let mut map = BTreeMap::new();
    walk(root, "", &mut map)?;
    Ok(map)
}

/// 递归校验两个路径（同为文件或同为目录）是否结构与全字节内容完全一致（拒绝重解析点）。
pub fn paths_equal_recursive(a: &Path, b: &Path) -> Result<bool> {
    ensure_no_reparse_point(a)?;
    ensure_no_reparse_point(b)?;
    let meta_a = fs::symlink_metadata(a)?;
    let meta_b = fs::symlink_metadata(b)?;
    if meta_a.is_file() && meta_b.is_file() {
        return files_byte_equal(a, b);
    }
    if !(meta_a.is_dir() && meta_b.is_dir()) {
        return Ok(false);
    }
    let tree_a = collect_tree_entries(a)?;
    let tree_b = collect_tree_entries(b)?;
    if tree_a.len() != tree_b.len() {
        return Ok(false);
    }
    for (rel, (kind_a, path_a)) in &tree_a {
        let Some((kind_b, path_b)) = tree_b.get(rel) else {
            return Ok(false);
        };
        if kind_a != kind_b {
            return Ok(false);
        }
        if *kind_a == TreeEntryKind::File && !files_byte_equal(path_a, path_b)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn copy_file_via_staging(src: &Path, dst: &Path) -> Result<()> {
    let bytes = fs::read(src).with_context(|| format!("读取源文件失败: {}", src.display()))?;
    write_file_atomic(dst, &bytes)?;
    if !files_byte_equal(src, dst)? {
        let _ = fs::remove_file(dst);
        bail!(
            "复制后完整性校验失败: {} -> {}",
            src.display(),
            dst.display()
        );
    }
    Ok(())
}

fn copy_dir_via_staging(src: &Path, dst: &Path) -> Result<()> {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp = dst.as_os_str().to_os_string();
    tmp.push(format!(".{}.{seq}.staging", std::process::id()));
    let staging = PathBuf::from(tmp);
    ensure_no_reparse_point(&staging)?;

    let copy_and_verify = (|| -> Result<()> {
        copy_path_recursive(src, &staging)?;
        if !paths_equal_recursive(src, &staging)? {
            bail!(
                "目录复制后完整性校验失败: {} -> {}",
                src.display(),
                staging.display()
            );
        }
        fs::rename(&staging, dst).with_context(|| {
            format!(
                "提交暂存目录失败: {} -> {}",
                staging.display(),
                dst.display()
            )
        })?;
        Ok(())
    })();

    if let Err(err) = copy_and_verify {
        if staging.exists() {
            let _ = fs::remove_dir_all(&staging);
        }
        return Err(err);
    }
    Ok(())
}

fn is_cross_device_error(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        // ERROR_NOT_SAME_DEVICE = 17
        err.raw_os_error() == Some(17)
    }
    #[cfg(not(windows))]
    {
        // EXDEV = 18
        err.raw_os_error() == Some(18)
    }
}

#[cfg(windows)]
pub(crate) fn move_same_volume_no_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }
    let src_w = to_wide_null(src.as_os_str());
    let dst_w = to_wide_null(dst.as_os_str());
    // dw_flags = 0：严格同卷原子移动，既不允许跨卷复制（无 MOVEFILE_COPY_ALLOWED），也不允许覆盖已存在目标。
    if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn move_same_volume_no_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    if dst.try_exists()? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "target already exists",
        ));
    }
    fs::rename(src, dst)
}

#[cfg(windows)]
fn probe_single_entry_delete_only(path: &Path, is_dir: bool) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    const DELETE_RIGHT: u32 = 0x0001_0000;
    let wide = to_wide_null(path.as_os_str());
    let flags = if is_dir {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    } else {
        FILE_FLAG_OPEN_REPARSE_POINT
    };
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            DELETE_RIGHT,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    unsafe {
        let _ = CloseHandle(handle);
    }
    Ok(())
}

#[cfg(not(windows))]
fn probe_single_entry_delete_only(_path: &Path, _is_dir: bool) -> std::io::Result<()> {
    Ok(())
}

/// 核验 `src` 与 `dst`（或其最近存在的祖先目录）是否位于同一 NTFS/文件系统卷，且路径链不含重解析点。
#[cfg(windows)]
pub(crate) fn is_same_volume(src: &Path, dst: &Path) -> Result<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, GetVolumePathNameW, OPEN_EXISTING,
    };

    fn query_volume_identity(path: &Path) -> Result<Option<(u32, String)>> {
        for part in path.ancestors().filter(|x| x.parent().is_some()) {
            ensure_no_reparse_point(part)?;
        }
        let wide = to_wide_null(path.as_os_str());
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Ok(None);
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok_info = unsafe { GetFileInformationByHandle(handle, &mut info) };
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok_info == 0 || info.dwVolumeSerialNumber == 0 {
            return Ok(None);
        }
        let mut vol_buf = vec![0u16; 512];
        let ok_vol = unsafe {
            GetVolumePathNameW(wide.as_ptr(), vol_buf.as_mut_ptr(), vol_buf.len() as u32)
        };
        if ok_vol == 0 {
            return Ok(None);
        }
        let len = vol_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(vol_buf.len());
        let vol_name = String::from_utf16_lossy(&vol_buf[..len]).to_ascii_lowercase();
        if vol_name.is_empty() {
            return Ok(None);
        }
        Ok(Some((info.dwVolumeSerialNumber, vol_name)))
    }

    ensure_no_reparse_point(src)?;
    if !src.try_exists()? {
        return Ok(false);
    }
    let mut dst_anchor = dst;
    while !dst_anchor.try_exists()? {
        let Some(parent) = dst_anchor.parent() else {
            return Ok(false);
        };
        dst_anchor = parent;
    }
    let Some(a) = query_volume_identity(src)? else {
        return Ok(false);
    };
    let Some(b) = query_volume_identity(dst_anchor)? else {
        return Ok(false);
    };
    Ok(a.0 == b.0 && a.1 == b.1)
}

#[cfg(not(windows))]
pub(crate) fn is_same_volume(_src: &Path, _dst: &Path) -> Result<bool> {
    Ok(false)
}

/// 严格限定的纯同卷无覆盖移入探测（绝不用于补丁/覆盖/离线/还原/目录/已存在目标）：
/// - 仅当 `src` 为非重解析点常规文件、`vault_dst` 尚不存在且双方已核实位于同一卷时，
///   使用 `DELETE` 权限探测（同卷无覆盖 `MoveFileExW` 仅需 `DELETE` 权限，真实非共享删除锁如 SQLite 仍会失败，
///   而仅因映像映射阻止 `FILE_WRITE_DATA` 却允许同卷改名的运行中 EXE 可通过）。
/// - 任一前提不满足时，自动回落到最严格的 `check_path_unlocked_for_move`（`DELETE | FILE_WRITE_DATA`）。
pub(crate) fn check_pure_same_volume_move_unlocked(src: &Path, vault_dst: &Path) -> Result<()> {
    ensure_no_reparse_point(src)?;
    ensure_no_reparse_point(vault_dst)?;
    if !src.try_exists()? {
        return Ok(());
    }
    let meta = fs::symlink_metadata(src)?;
    if !meta.is_file() || vault_dst.try_exists()? || !is_same_volume(src, vault_dst)? {
        return check_path_unlocked_for_move(src);
    }
    if let Err(err) = probe_single_entry_delete_only(src, false) {
        bail!(
            "目标文件正被非共享删除锁占用，无法同卷移入保险箱: {} ({err})",
            src.display()
        );
    }
    Ok(())
}

/// 以零写入、零删除的只读探针检测目标文件/目录当前是否可安全移动或替换。
/// Windows 下通过 `CreateFileW` 请求 `DELETE`（及非只读文件的 `FILE_WRITE_DATA`）并立即关闭句柄，
/// 可提前捕获类似 SQLite（仅共享读写、不共享删除）或已映射 DLL/EXE 的占用，不修改文件内容或时间戳。
#[cfg(windows)]
fn probe_single_entry_unlocked(path: &Path, is_dir: bool) -> std::io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_READONLY, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_DATA, OPEN_EXISTING,
    };

    const DELETE_RIGHT: u32 = 0x0001_0000;
    let wide = to_wide_null(path.as_os_str());
    let (desired_access, flags) = if is_dir {
        (
            DELETE_RIGHT,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    } else {
        let meta = fs::symlink_metadata(path)?;
        let access = if meta.file_attributes() & FILE_ATTRIBUTE_READONLY == 0 {
            DELETE_RIGHT | FILE_WRITE_DATA
        } else {
            DELETE_RIGHT
        };
        (access, FILE_FLAG_OPEN_REPARSE_POINT)
    };
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    unsafe {
        let _ = CloseHandle(handle);
    }
    Ok(())
}

#[cfg(not(windows))]
fn probe_single_entry_unlocked(_path: &Path, _is_dir: bool) -> std::io::Result<()> {
    Ok(())
}

fn collect_locked_in_tree(
    path: &Path,
    display_rel: &str,
    out: &mut Vec<(String, String)>,
    limit: usize,
) -> Result<()> {
    if out.len() >= limit || !path.try_exists()? {
        return Ok(());
    }
    ensure_no_reparse_point(path)?;
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        if let Err(err) = probe_single_entry_unlocked(path, true) {
            out.push((display_rel.to_string(), format!("{err}")));
            if out.len() >= limit {
                return Ok(());
            }
        }
        let mut children: Vec<_> = fs::read_dir(path)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|e| e.path())
            .collect();
        children.sort();
        for child in children {
            if out.len() >= limit {
                break;
            }
            let name = child
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let child_rel = if display_rel.is_empty() {
                name
            } else {
                format!("{display_rel}\\{name}")
            };
            collect_locked_in_tree(&child, &child_rel, out, limit)?;
        }
    } else if meta.is_file()
        && let Err(err) = probe_single_entry_unlocked(path, false)
    {
        out.push((display_rel.to_string(), err.to_string()));
    }
    Ok(())
}

/// 递归检测单个文件或目录树是否无进程占用（拒绝重解析点，零修改）。
pub fn check_path_unlocked_for_move(path: &Path) -> Result<()> {
    let mut locked = Vec::new();
    let label = path.display().to_string();
    collect_locked_in_tree(path, &label, &mut locked, 1)?;
    if let Some((target, reason)) = locked.into_iter().next() {
        bail!("目标文件或目录正被占用，无法安全移动/替换: {target} ({reason})");
    }
    Ok(())
}

/// 批量检测 `base` 下的相对路径（含子目录内所有文件）是否存在文件/目录占用，返回 `(相对路径, 错误原因)`。
pub fn check_paths_unlocked_for_move(
    base: &Path,
    rel_paths: &[String],
) -> Result<Vec<(String, String)>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut locked = Vec::new();
    for rel in rel_paths {
        let norm = rel.replace('/', "\\");
        if !seen.insert(norm.to_ascii_lowercase()) {
            continue;
        }
        let full = safe_join_under(base, &norm)?;
        collect_locked_in_tree(&full, &norm, &mut locked, 12)?;
        if locked.len() >= 12 {
            break;
        }
    }
    Ok(locked)
}

/// 先探测整棵目录树无占用，再在同卷将其原子移出原索引树到受控受保护的暂存目录（不覆盖、不跨卷复制），
/// 移出成功后再执行物理清理；若发生占用或权限拒绝则原目录保持 100% 完整，绝不删半。
pub(crate) fn atomic_evict_dir_via_vault_staging(
    vault_root: &Path,
    target_dir: &Path,
) -> Result<()> {
    ensure_no_reparse_point(vault_root)?;
    ensure_no_reparse_point(target_dir)?;
    check_path_unlocked_for_move(target_dir)?;

    let staging_root = vault_root.join("_recovery_staging");
    ensure_trusted_vault_dir(&staging_root)?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir_name = target_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dir");
    let staged = staging_root.join(format!("{dir_name}.{}.{seq}", std::process::id()));
    ensure_no_reparse_point(&staged)?;
    if staged.try_exists()? {
        bail!("暂存清理目录已存在，拒绝覆盖: {}", staged.display());
    }

    if let Err(err) = move_same_volume_no_replace(target_dir, &staged) {
        let _ = fs::remove_dir(&staging_root);
        return Err(err).with_context(|| {
            format!(
                "同卷原子移出待去重备份目录失败（备份目录内文件可能正被占用，原备份与现用文件均保持完整未删半）: {} -> {}",
                target_dir.display(),
                staged.display()
            )
        });
    }

    // 至此原索引树中的目录已原子移出；清理受控暂存副本并回收空暂存根。
    let rm_res = fs::remove_dir_all(&staged)
        .with_context(|| format!("清理已移出索引的暂存副本失败: {}", staged.display()));
    let _ = fs::remove_dir(&staging_root);
    rm_res
}

/// 将目标文件或目录安全移动到隔离保险箱：
/// - 若保险箱目标尚不存在：优先执行同卷原子移动（不覆盖、不跨卷复制）；
///   遇到同卷占用/权限错误（如 os error 32 / 5）立即中止，绝不降级为“复制后删除”造成半删与未登记残留；
///   仅在系统明确报告跨卷错误（`ERROR_NOT_SAME_DEVICE` / `EXDEV`）时才先校验无占用再经独立暂存+全字节校验移动。
/// - 若保险箱目标已存在：仅当双方结构与内容完全一致且源无占用时才清理源，否则保留双方不动并报错，绝不丢文件。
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

    if vault_dst.exists() {
        if !paths_equal_recursive(src, vault_dst)? {
            bail!(
                "保险箱目标已存在且与源文件/目录内容不一致（疑似残缺或冲突备份），已中止移入并保留双方数据: {} (保险箱: {})",
                src.display(),
                vault_dst.display()
            );
        }
        check_path_unlocked_for_move(src)?;
    } else {
        match move_same_volume_no_replace(src, vault_dst) {
            Ok(()) => return Ok(true),
            Err(err) if is_cross_device_error(&err) => {
                check_path_unlocked_for_move(src)?;
                if src.is_dir() {
                    copy_dir_via_staging(src, vault_dst)?;
                } else {
                    copy_file_via_staging(src, vault_dst)?;
                }
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "同卷原子移入保险箱失败（文件或目录可能正被占用或无权限，源目录与保险箱均未做部分删改）: {} -> {}",
                        src.display(),
                        vault_dst.display()
                    )
                });
            }
        }
    }

    if src.is_dir() {
        fs::remove_dir_all(src).with_context(|| format!("移除原目录失败: {}", src.display()))?;
    } else {
        fs::remove_file(src).with_context(|| format!("移除原文件失败: {}", src.display()))?;
    }
    Ok(true)
}

/// 从隔离保险箱还原文件或目录到原位置（拒绝重解析点，若目标已存在且内容不同则拒绝覆盖并保留双方数据）。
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
            if paths_equal_recursive(vault_src, dst)? {
                fs::remove_file(vault_src)?;
                return Ok(true);
            }
            bail!(
                "还原目标文件已存在且与保险箱备份内容不一致，已拒绝覆盖并保留双方文件: {} (备份: {})",
                dst.display(),
                vault_src.display()
            );
        }
        match move_same_volume_no_replace(vault_src, dst) {
            Ok(()) => {
                reset_dacl_to_inherit_recursive(dst)?;
                return Ok(true);
            }
            Err(err) if is_cross_device_error(&err) => {
                copy_file_via_staging(vault_src, dst)?;
                fs::remove_file(vault_src)?;
                return Ok(true);
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "同卷原子还原文件失败（文件可能正被占用或无权限）: {} -> {}",
                        vault_src.display(),
                        dst.display()
                    )
                });
            }
        }
    }

    // 目录还原：禁止直接删除已有不同内容的目标目录。
    if dst.exists() {
        if paths_equal_recursive(vault_src, dst)? {
            fs::remove_dir_all(vault_src)?;
            return Ok(true);
        }
        bail!(
            "还原目标目录已存在且与保险箱备份不一致，已拒绝覆盖以免丢失文件: {} (备份: {})",
            dst.display(),
            vault_src.display()
        );
    }
    match move_same_volume_no_replace(vault_src, dst) {
        Ok(()) => {
            reset_dacl_to_inherit_recursive(dst)?;
            Ok(true)
        }
        Err(err) if is_cross_device_error(&err) => {
            copy_dir_via_staging(vault_src, dst)?;
            fs::remove_dir_all(vault_src)?;
            Ok(true)
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "同卷原子还原目录失败（目录或文件可能正被占用或无权限）: {} -> {}",
                vault_src.display(),
                dst.display()
            )
        }),
    }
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
        fs::create_dir(&p).unwrap();
        p
    }

    #[test]
    fn atomic_backup_never_replaces_existing_bytes() {
        let dir = temp_dir("create_only");
        let target = backup_path(&dir.join("main.js"));
        create_file_atomic(&target, b"first").unwrap();
        assert!(create_file_atomic(&target, b"second").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"first");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[cfg(windows)]
    fn state_replacement_tolerates_short_read_lock() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = temp_dir("short_lock");
        let path = dir.join("state.json");
        write_file_atomic(&path, b"one").unwrap();
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            drop(reader);
        });
        let result = write_file_atomic(&path, b"two");
        release.join().unwrap();
        result.unwrap();
        assert_eq!(fs::read(path).unwrap(), b"two");
        fs::remove_dir_all(dir).unwrap();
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
        let err = OperationLock::acquire(&dir)
            .err()
            .expect("重复获取锁应失败");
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

    #[test]
    fn review_existing_partial_vault_should_not_discard_source() {
        let dir = temp_dir("partial_vault");
        let src = dir.join("src");
        let dst = dir.join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("part1"), b"a").unwrap();
        fs::write(src.join("part2"), b"b").unwrap();
        fs::write(dst.join("part1"), b"a").unwrap();

        let res = move_to_vault(&src, &dst);
        assert!(res.is_err(), "保险箱已存在残缺目标时应报错保留源数据");
        assert!(src.join("part2").is_file(), "源文件 part2 绝不可被丢弃");
        assert_eq!(fs::read(src.join("part2")).unwrap(), b"b");
        assert!(dst.join("part1").is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_operation_lock_shares_across_versions_with_same_vault() {
        let root = temp_dir("shared_vault_lock");
        let v1 = root.join("6.0.0.39");
        let v2 = root.join("6.0.0.40");
        fs::create_dir_all(&v1).unwrap();
        fs::create_dir_all(&v2).unwrap();

        let _lock1 = OperationLock::acquire(&v1).unwrap();
        let err = OperationLock::acquire(&v2)
            .err()
            .expect("共享同一保险箱根的另一版本目录并发加锁应被阻止");
        assert!(format!("{err:#}").contains("正在处理"));
        drop(_lock1);

        let _lock2 = OperationLock::acquire(&v2).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_restore_from_vault_refuses_clobbering_conflicting_dir() {
        let dir = temp_dir("restore_dir_conflict");
        let vault_src = dir.join("vault_old");
        let dst = dir.join("target_dir");
        fs::create_dir_all(&vault_src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(vault_src.join("a.txt"), b"from-old").unwrap();
        fs::write(dst.join("a.txt"), b"from-new").unwrap();
        fs::write(dst.join("extra.txt"), b"keep-me").unwrap();

        let err = restore_from_vault(&vault_src, &dst).unwrap_err();
        assert!(format!("{err:#}").contains("拒绝覆盖"));
        assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"from-new");
        assert_eq!(fs::read(dst.join("extra.txt")).unwrap(), b"keep-me");
        assert_eq!(fs::read(vault_src.join("a.txt")).unwrap(), b"from-old");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn test_restore_from_vault_resets_protected_dacl_and_restores_inheritance() {
        use std::ffi::OsStr;

        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                string_security_descriptor: *const u16,
                string_sd_revision: u32,
                security_descriptor: *mut *mut core::ffi::c_void,
                security_descriptor_size: *mut u32,
            ) -> i32;
            fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
                security_descriptor: *mut core::ffi::c_void,
                requested_string_sd_revision: u32,
                security_information: u32,
                string_security_descriptor: *mut *mut u16,
                string_security_descriptor_len: *mut u32,
            ) -> i32;
            fn GetNamedSecurityInfoW(
                p_object_name: *const u16,
                object_type: u32,
                security_info: u32,
                ppsid_owner: *mut *mut core::ffi::c_void,
                ppsid_group: *mut *mut core::ffi::c_void,
                pp_dacl: *mut *mut core::ffi::c_void,
                pp_sacl: *mut *mut core::ffi::c_void,
                pp_security_descriptor: *mut *mut core::ffi::c_void,
            ) -> u32;
            fn SetNamedSecurityInfoW(
                p_object_name: *const u16,
                object_type: u32,
                security_info: u32,
                psid_owner: *mut core::ffi::c_void,
                psid_group: *mut core::ffi::c_void,
                p_dacl: *mut core::ffi::c_void,
                p_sacl: *mut core::ffi::c_void,
            ) -> u32;
            fn GetSecurityDescriptorControl(
                p_security_descriptor: *mut core::ffi::c_void,
                p_control: *mut u16,
                lpdw_revision: *mut u32,
            ) -> i32;
            fn GetSecurityDescriptorDacl(
                p_security_descriptor: *mut core::ffi::c_void,
                lpb_dacl_present: *mut i32,
                p_dacl: *mut *mut core::ffi::c_void,
                lpb_dacl_defaulted: *mut i32,
            ) -> i32;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        }

        const SDDL_REVISION_1: u32 = 1;
        const SE_FILE_OBJECT: u32 = 1;
        const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
        const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
        const SE_DACL_PROTECTED: u16 = 0x1000;

        fn apply_protected_sddl(path: &Path, sddl_str: &str) {
            let sddl = to_wide_null(OsStr::new(sddl_str));
            let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(ok, 0);
            let mut present = 0;
            let mut defaulted = 0;
            let mut dacl = std::ptr::null_mut();
            assert_ne!(
                unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) },
                0
            );
            assert_ne!(present, 0);
            assert!(!dacl.is_null());
            let path_w = to_wide_null(path.as_os_str());
            let status = unsafe {
                SetNamedSecurityInfoW(
                    path_w.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null_mut(),
                )
            };
            unsafe {
                let _ = LocalFree(sd);
            }
            assert_eq!(status, 0, "SetNamedSecurityInfoW failed: {status}");
        }

        fn inspect_dacl(path: &Path) -> (u16, bool, bool, String) {
            let path_w = to_wide_null(path.as_os_str());
            let mut dacl = std::ptr::null_mut();
            let mut sd = std::ptr::null_mut();
            let status = unsafe {
                GetNamedSecurityInfoW(
                    path_w.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut dacl,
                    std::ptr::null_mut(),
                    &mut sd,
                )
            };
            assert_eq!(status, 0, "GetNamedSecurityInfoW failed: {status}");
            let mut control = 0u16;
            let mut rev = 0u32;
            assert_ne!(
                unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) },
                0
            );
            let mut present = 0;
            let mut defaulted = 0;
            let mut dacl_ptr = std::ptr::null_mut();
            assert_ne!(
                unsafe {
                    GetSecurityDescriptorDacl(sd, &mut present, &mut dacl_ptr, &mut defaulted)
                },
                0
            );
            let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
            let mut sddl_len = 0u32;
            assert_ne!(
                unsafe {
                    ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        sd,
                        SDDL_REVISION_1,
                        DACL_SECURITY_INFORMATION,
                        &mut sddl_ptr,
                        &mut sddl_len,
                    )
                },
                0
            );
            let mut len = 0usize;
            unsafe {
                while *sddl_ptr.add(len) != 0 {
                    len += 1;
                }
            }
            let sddl =
                String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sddl_ptr, len) });
            unsafe {
                let _ = LocalFree(sddl_ptr.cast());
                let _ = LocalFree(sd);
            }
            (control, present != 0, !dacl_ptr.is_null(), sddl)
        }

        let dir = temp_dir("restore_acl_inherit");
        let parent = dir.join("install").join("6.0.2.30").join("MiSmartShare");
        let src_dir = parent.join("handoff");
        let nested_file = src_dir.join("handoff_svc.exe");
        let sibling_dir = parent.join("fresh_sibling");
        let sibling_file = sibling_dir.join("fresh.txt");
        let vault = dir.join("vault");
        let vault_files = vault.join("files");

        fs::create_dir_all(&parent).unwrap();
        // 模拟 C:\Program Files\MI\XiaomiPCManager\6.0.2.30\MiSmartShare：父目录带有可继承的 BUILTIN\Users (Read+Execute)
        apply_protected_sddl(
            &parent,
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)(A;OICI;FRFX;;;BU)",
        );

        fs::create_dir_all(&src_dir).unwrap();
        fs::write(&nested_file, b"svc").unwrap();
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::write(&sibling_file, b"fresh").unwrap();
        fs::create_dir_all(&vault_files).unwrap();

        // 在独立测试保险箱目录上施加受保护 DACL（包含 OW 以兼容非提权运行 cargo test）
        let protected_sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";
        apply_protected_sddl(&vault, protected_sddl);

        let vault_handoff = vault_files.join("handoff");
        assert!(move_to_vault(&src_dir, &vault_handoff).unwrap());
        // 模拟后续 ensure_trusted_vault_dir 重新加固保险箱并向下传播受保护继承 ACE
        apply_protected_sddl(&vault, protected_sddl);
        let (_, _, _, vault_sddl) = inspect_dacl(&vault_handoff);
        assert!(
            !vault_sddl.contains(";;;BU)"),
            "保险箱内部目录不应保留普通用户访问权: {vault_sddl}"
        );

        // 也测试单文件还原路径
        let single_src = parent.join("single.dll");
        fs::write(&single_src, b"single").unwrap();
        let vault_single = vault_files.join("single.dll");
        assert!(move_to_vault(&single_src, &vault_single).unwrap());
        apply_protected_sddl(&vault, protected_sddl);

        assert!(restore_from_vault(&vault_handoff, &src_dir).unwrap());
        assert!(restore_from_vault(&vault_single, &single_src).unwrap());

        let (expected_dir_ctrl, _, _, expected_dir_sddl) = inspect_dacl(&sibling_dir);
        let (expected_file_ctrl, _, _, expected_file_sddl) = inspect_dacl(&sibling_file);

        for (target, exp_ctrl, exp_sddl) in [
            (&src_dir, expected_dir_ctrl, &expected_dir_sddl),
            (&nested_file, expected_file_ctrl, &expected_file_sddl),
            (&single_src, expected_file_ctrl, &expected_file_sddl),
        ] {
            let (ctrl, present, non_null_dacl, sddl) = inspect_dacl(target);
            assert!(present && non_null_dacl, "绝不可写入 NULL DACL: {sddl}");
            assert_eq!(
                ctrl & SE_DACL_PROTECTED,
                0,
                "还原后绝不可保留 PROTECTED_DACL: {} -> {sddl}",
                target.display()
            );
            assert!(
                !sddl.starts_with("D:P") && sddl.contains("ID;") && sddl.contains(";;;BU)"),
                "还原后应重新包含父目录继承 ACE（含 BU）: {} -> {sddl}",
                target.display()
            );
            assert_eq!(ctrl & SE_DACL_PROTECTED, exp_ctrl & SE_DACL_PROTECTED);
            assert_eq!(sddl, *exp_sddl, "还原后 ACL 应与同级新创建对象一致");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn move_to_vault_and_lock_probe_fail_atomically_on_real_locked_dir_child() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = temp_dir("locked_move_atomic");
        let ver = dir.join("6.0.2.47");
        let src_data = ver.join(r"Plugins\data");
        let vault_data = dir.join(r"_bettermipc_vault\files\Plugins\data");
        fs::create_dir_all(&src_data).unwrap();
        let files = [
            ("bc40176faf25412aba25222375892f17", &b""[..]),
            ("rubbish.dat", &b"dat-bytes"[..]),
            ("rubbish.db", &b"sqlite-db-bytes"[..]),
            ("rubbish_template.db", &b"template-bytes"[..]),
        ];
        for (name, bytes) in files {
            fs::write(src_data.join(name), bytes).unwrap();
        }

        // 1. 模拟 SQLite 共享读写、禁止删除句柄（FILE_SHARE_READ | FILE_SHARE_WRITE = 3）
        let lock_rw = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(1 | 2)
            .open(src_data.join("rubbish.db"))
            .unwrap();

        let locked = check_paths_unlocked_for_move(&ver, &[r"Plugins\data".to_string()]).unwrap();
        assert!(
            locked
                .iter()
                .any(|(p, _)| p.eq_ignore_ascii_case(r"Plugins\data\rubbish.db")),
            "占用探针必须捕获目录内被 SQLite 式句柄锁定的子文件: {locked:?}"
        );

        let err = move_to_vault(&src_data, &vault_data).unwrap_err();
        assert!(
            format!("{err:#}").contains("同卷原子移入保险箱失败"),
            "同卷占用失败绝不可降级为复制再删除: {err:#}"
        );
        assert!(!vault_data.exists(), "同卷原子移入失败后保险箱侧必须零残留");
        for (name, bytes) in files {
            assert_eq!(
                fs::read(src_data.join(name)).unwrap(),
                bytes,
                "源目录文件 {name} 必须 100% 保持完整未删半"
            );
        }
        drop(lock_rw);

        // 2. 独占句柄（share_mode = 0）同样必须在探针与原子移入处被拦截
        let lock_excl = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(src_data.join("rubbish.db"))
            .unwrap();
        assert!(
            !check_paths_unlocked_for_move(&ver, &[r"Plugins\data".to_string()])
                .unwrap()
                .is_empty()
        );
        assert!(move_to_vault(&src_data, &vault_data).is_err());
        assert!(!vault_data.exists());
        drop(lock_excl);

        // 3. 释放句柄后探针通过且原子移入成功
        assert!(
            check_paths_unlocked_for_move(&ver, &[r"Plugins\data".to_string()])
                .unwrap()
                .is_empty()
        );
        assert!(move_to_vault(&src_data, &vault_data).unwrap());
        assert!(!src_data.exists());
        for (name, bytes) in files {
            assert_eq!(fs::read(vault_data.join(name)).unwrap(), bytes);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn atomic_evict_dir_via_vault_staging_fails_atomically_when_locked() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = temp_dir("locked_evict_staging");
        let vault = dir.join("_bettermipc_vault");
        let vault_data = vault.join(r"files\Plugins\data");
        fs::create_dir_all(&vault_data).unwrap();
        let files = [
            ("bc40176faf25412aba25222375892f17", &b""[..]),
            ("rubbish.dat", &b"dat-bytes"[..]),
            ("rubbish.db", &b"sqlite-db-bytes"[..]),
            ("rubbish_template.db", &b"template-bytes"[..]),
        ];
        for (name, bytes) in files {
            fs::write(vault_data.join(name), bytes).unwrap();
        }

        let lock_rw = OpenOptions::new()
            .read(true)
            .share_mode(1 | 2)
            .open(vault_data.join("rubbish.db"))
            .unwrap();

        let err = atomic_evict_dir_via_vault_staging(&vault, &vault_data).unwrap_err();
        assert!(
            format!("{err:#}").contains("正被占用"),
            "保险箱重复目录被占用时必须提前拒绝: {err:#}"
        );
        for (name, bytes) in files {
            assert_eq!(
                fs::read(vault_data.join(name)).unwrap(),
                bytes,
                "去重失败时保险箱内原备份 {name} 绝不可被删半"
            );
        }
        assert!(
            !vault.join("_recovery_staging").exists(),
            "未进入移出阶段前不应残留暂存目录"
        );
        drop(lock_rw);

        atomic_evict_dir_via_vault_staging(&vault, &vault_data).unwrap();
        assert!(!vault_data.exists());
        assert!(!vault.join("_recovery_staging").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn pure_same_volume_delete_probe_allows_image_mapped_exe_but_rejects_real_lock_and_existing_dst()
     {
        use std::io::{BufRead, BufReader};
        use std::os::windows::fs::OpenOptionsExt;
        use std::process::{Child, Command, Stdio};

        struct Guard(Option<Child>);
        impl Drop for Guard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        let dir = temp_dir("same_vol_delete_probe");
        let ver = dir.join("6.0.2.30");
        let vault_files = dir.join("_bettermipc_vault").join("files");
        fs::create_dir_all(&ver).unwrap();

        let self_exe = std::env::current_exe().unwrap();
        let osd_exe = ver.join("OSDUtility.exe");
        let vault_osd = vault_files.join("OSDUtility.exe");
        fs::copy(&self_exe, &osd_exe).unwrap();

        let mut child = Command::new(&osd_exe)
            .args([
                "--exact",
                "infra::process::tests::_sleep_helper_for_process_tests",
                "--nocapture",
            ])
            .env("BETTERMIPC_TEST_SLEEP_CHILD", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0);
            if line.trim() == "READY" {
                break;
            }
        }
        let _guard = Guard(Some(child));

        // 1. 映像映射中的运行 EXE 会阻止 FILE_WRITE_DATA，因此常规严格探测必然失败
        assert!(
            check_path_unlocked_for_move(&osd_exe).is_err(),
            "运行中 EXE 映像映射应阻止严格 DELETE|FILE_WRITE_DATA 探测"
        );
        // 2. 同卷无覆盖移入目标尚不存在时，严格限定的纯同卷 DELETE 探测可通过
        assert!(is_same_volume(&osd_exe, &vault_osd).unwrap());
        check_pure_same_volume_move_unlocked(&osd_exe, &vault_osd).unwrap();

        // 3. 若保险箱目标已存在（不再是纯无覆盖改名），必须回落到严格探测并失败
        fs::create_dir_all(&vault_files).unwrap();
        fs::write(&vault_osd, b"existing").unwrap();
        assert!(
            check_pure_same_volume_move_unlocked(&osd_exe, &vault_osd).is_err(),
            "目标已存在时绝不可放宽为 DELETE 探测"
        );
        fs::remove_file(&vault_osd).unwrap();

        // 4. 真实非共享删除锁（如 SQLite share_mode(1|2)）必须同时被 DELETE 探测与严格探测拦截
        let real_locked = ver.join("rubbish.db");
        let vault_db = vault_files.join("rubbish.db");
        fs::write(&real_locked, b"sqlite").unwrap();
        let _lock = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(1 | 2)
            .open(&real_locked)
            .unwrap();
        assert!(check_path_unlocked_for_move(&real_locked).is_err());
        assert!(
            check_pure_same_volume_move_unlocked(&real_locked, &vault_db).is_err(),
            "真实非共享删除锁绝不可被 DELETE 探测绕过"
        );

        drop(_lock);
        drop(_guard);
        let _ = fs::remove_dir_all(&dir);
    }
}
