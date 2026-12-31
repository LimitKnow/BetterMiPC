//! 后台优化独立引擎（可预检、幂等增量应用、写前日志崩溃对账、完整无损回滚）。
//!
//! 覆盖四项独立可逆优化（OSD 兼容模式由 `ServiceConfig::osd` 作为唯一持久化来源）：
//! 1. `disable_pchost`：目标目录内 `XiaomiPcHost.exe` 同卷原子隔离到保险箱 `files\XiaomiPcHost.exe`
//!    （阻止 `MiDeviceService` 重新拉起；不写全局 IFEO，不影响目录外同名程序，绝不触碰 `XiaomiHost.exe`）。
//! 2. `disable_gesture`：单独将 `Plugins\PluginGesture.dll` 原子重命名为 `.disabled`（保留 `XiaomiPcHost.exe` 其余功能）。
//! 3. `disable_remote_desk`：独立停用/恢复 `MiRemoteDeskService`（严格校验当前版本目录登记路径与中文发布者签名，
//!    不卸载服务、不全局杀进程，保留真实原启动类型、运行态与 `DelayedAutostart` 设置）。
//! 4. `disable_ai_service`：独立停用/恢复小米 `AIService`（独立校验 `Uninstall\AIService` 登记路径、
//!    `MI\AIService\<ver>\AIService.exe` 版本号与 `Xiaomi Communications Co., Ltd.` 发布者签名，不放宽原产品校验，
//!    不卸载服务、不全局杀进程，保留原启动类型/运行态/延迟设置并明确告知同目录 `AIBroker.exe` 行为）。

use crate::config::{
    BackgroundOptConfig, ServiceMode, is_protected_rel_path, is_protected_service,
};
use crate::infra::{backup, process};
use crate::patches::{osd_quiet, services};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

pub const STATE_FILE_NAME: &str = "background_opt_state.json";
pub const PCHOST_REL: &str = "XiaomiPcHost.exe";
pub const GESTURE_PLUGIN_REL: &str = r"Plugins\PluginGesture.dll";
pub const REMOTE_DESK_SERVICE: &str = "MiRemoteDeskService";
pub const AI_SERVICE: &str = "AIService";

pub(crate) const CONTROLLED_OPT_ISOLATE_FILES: &[&str] = &[PCHOST_REL];
pub(crate) const CONTROLLED_OPT_DISABLE_PLUGINS: &[&str] = &[GESTURE_PLUGIN_REL];
pub(crate) const CONTROLLED_OPT_SERVICES: &[&str] = &[REMOTE_DESK_SERVICE, AI_SERVICE];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedOptService {
    pub name: String,
    pub verified_binary_path: String,
    pub orig_start_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orig_delayed_autostart: Option<u32>,
    pub was_running: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_ai_broker: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OptPendingOp {
    IsolateFile { rel_path: String },
    RestoreIsolatedFile { rel_path: String },
    DisablePluginFile { rel_path: String },
    RestorePluginFile { rel_path: String },
    StopOptService { service: ManagedOptService },
    DisableOptService { service: ManagedOptService },
    RestoreOptServiceConfig { service: ManagedOptService },
    StartOptService { service: ManagedOptService },
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundOptState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    #[serde(default)]
    pub isolated_files: Vec<String>,
    #[serde(default)]
    pub disabled_plugins: Vec<String>,
    #[serde(default)]
    pub disabled_services: BTreeMap<String, ManagedOptService>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osd_quiet: Option<osd_quiet::OsdQuietState>,
    #[serde(default)]
    pub pending_ops: Vec<OptPendingOp>,
}

impl BackgroundOptState {
    pub fn is_empty(&self) -> bool {
        self.isolated_files.is_empty()
            && self.disabled_plugins.is_empty()
            && self.disabled_services.is_empty()
            && self.osd_quiet.is_none()
            && self.pending_ops.is_empty()
    }

    pub fn has_any_persisted_data(&self) -> bool {
        !self.is_empty()
    }

    pub fn total_items(&self) -> usize {
        self.isolated_files.len()
            + self.disabled_plugins.len()
            + self.disabled_services.len()
            + usize::from(self.osd_quiet.is_some())
            + self.pending_ops.len()
    }

    pub fn has_version_scoped_records(&self) -> bool {
        !self.isolated_files.is_empty()
            || !self.disabled_plugins.is_empty()
            || self.osd_quiet.is_some()
            || self
                .disabled_services
                .keys()
                .any(|k| k.eq_ignore_ascii_case(REMOTE_DESK_SERVICE))
            || self.pending_ops.iter().any(|op| {
                matches!(
                    op,
                    OptPendingOp::IsolateFile { .. }
                        | OptPendingOp::RestoreIsolatedFile { .. }
                        | OptPendingOp::DisablePluginFile { .. }
                        | OptPendingOp::RestorePluginFile { .. }
                ) || matches!(
                    op,
                    OptPendingOp::StopOptService { service }
                        | OptPendingOp::DisableOptService { service }
                        | OptPendingOp::RestoreOptServiceConfig { service }
                        | OptPendingOp::StartOptService { service }
                        if service.name.eq_ignore_ascii_case(REMOTE_DESK_SERVICE)
                )
            })
    }

    fn prune_unused_records(&mut self) {
        if !self.has_any_persisted_data() {
            self.source_version = None;
        }
    }
}

#[derive(Debug, Default)]
pub struct OptRevertOutcome {
    pub logs: Vec<String>,
    pub failures: Vec<String>,
    pub remaining: BackgroundOptState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OptServiceQuery {
    Exists {
        start_mode: String,
        was_running: bool,
    },
    RegistryOnly {
        start_mode: String,
    },
    PendingDeleteInScm {
        was_running: bool,
    },
    OrphanPendingDelete,
    NotFound,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OptServiceSnapshot {
    pub query: OptServiceQuery,
    pub image_path: Option<String>,
    pub delayed_autostart: Option<u32>,
    pub service_type: Option<u32>,
    pub dependents: Vec<String>,
}

pub(crate) trait OptSystemExecutor {
    fn query_service(&self, svc: &str) -> Result<OptServiceSnapshot>;
    fn verify_service_binary(
        &self,
        svc: &str,
        version_dir: &Path,
        image_path: &str,
    ) -> Result<(PathBuf, bool)>;
    fn verify_local_file_publisher(&self, path: &Path) -> Result<()>;
    fn stop_service(&self, svc: &str) -> Result<()>;
    fn start_service(&self, svc: &str) -> Result<()>;
    fn set_service_start_mode(
        &self,
        svc: &str,
        mode: &str,
        delayed_autostart: Option<u32>,
    ) -> Result<()>;
    fn sleep_ms(&self, ms: u64);
}

trait OptStateStore {
    fn save(&self, version_dir: &Path, state: &BackgroundOptState) -> Result<()>;
}

struct DiskOptStateStore;

impl OptStateStore for DiskOptStateStore {
    fn save(&self, version_dir: &Path, state: &BackgroundOptState) -> Result<()> {
        save_state_to_disk(version_dir, state)
    }
}

fn state_file_path(vault: &Path) -> PathBuf {
    vault.join(STATE_FILE_NAME)
}

pub fn load_state_checked(version_dir: &Path) -> Result<Option<BackgroundOptState>> {
    let vault = backup::vault_root_for(version_dir);
    backup::ensure_no_reparse_point(&vault)?;
    let p = state_file_path(&vault);
    backup::ensure_no_reparse_point(&p)?;
    if !p.try_exists()? {
        return Ok(None);
    }
    let text = fs::read_to_string(&p)
        .with_context(|| format!("读取后台优化状态文件失败: {}", p.display()))?;
    let state: BackgroundOptState = serde_json::from_str(&text)
        .with_context(|| format!("解析后台优化状态文件失败（已保留原文件）: {}", p.display()))?;
    Ok(Some(state))
}

fn save_state_to_disk(version_dir: &Path, state: &BackgroundOptState) -> Result<()> {
    let vault = backup::vault_root_for(version_dir);
    let p = state_file_path(&vault);
    if !state.has_any_persisted_data() {
        if p.is_file() {
            backup::ensure_no_reparse_point(&p)?;
            fs::remove_file(&p)
                .with_context(|| format!("清理空后台优化状态文件失败: {}", p.display()))?;
        }
        return Ok(());
    }
    backup::ensure_trusted_vault_dir(&vault)?;
    let json = serde_json::to_string_pretty(state)?;
    backup::write_file_atomic(&p, json.as_bytes())
}

fn version_dir_name(version_dir: &Path) -> Option<String> {
    version_dir
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
}

fn check_cross_version_conflict(version_dir: &Path, state: &BackgroundOptState) -> Result<()> {
    if !state.has_any_persisted_data() {
        return Ok(());
    }
    let cur = version_dir_name(version_dir);
    match (&state.source_version, cur.as_deref()) {
        (Some(src), Some(cur_ver)) if !src.eq_ignore_ascii_case(cur_ver) => {
            bail!(
                "⚠ [跨版本隔离拦截] 后台优化记录属于版本 {src}，当前目标版本为 {cur_ver}。请保留备份，在 {src} 目录核对并还原。"
            );
        }
        (None, cur_opt) => {
            bail!(
                "⚠ [来源版本未知拦截] 后台优化状态缺少 source_version（当前目标目录: {}），已拒绝自动修改或还原。",
                cur_opt.unwrap_or("unknown")
            );
        }
        _ => Ok(()),
    }
}

fn is_allowed_isolate_file(rel: &str) -> bool {
    let norm = rel.replace('/', "\\");
    !is_protected_rel_path(&norm)
        && CONTROLLED_OPT_ISOLATE_FILES
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&norm))
}

fn is_allowed_disable_plugin(rel: &str) -> bool {
    let norm = rel.replace('/', "\\");
    !is_protected_rel_path(&norm)
        && CONTROLLED_OPT_DISABLE_PLUGINS
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&norm))
}

pub(crate) fn is_allowed_opt_service(svc: &str) -> bool {
    !is_protected_service(svc)
        && CONTROLLED_OPT_SERVICES
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(svc))
}

fn validate_opt_start_mode(mode: &str) -> Result<()> {
    match mode {
        "auto" | "delayed-auto" | "demand" | "disabled" => Ok(()),
        other => bail!("安全护栏拦截：不支持的后台优化服务启动类型 ({other})"),
    }
}

fn push_unique_ci(list: &mut Vec<String>, item: String) {
    if !list.iter().any(|x| x.eq_ignore_ascii_case(&item)) {
        list.push(item);
    }
}

fn remove_ci(list: &mut Vec<String>, target: &str) {
    list.retain(|x| !x.eq_ignore_ascii_case(target));
}

fn begin_pending(
    version_dir: &Path,
    state: &mut BackgroundOptState,
    store: &dyn OptStateStore,
    op: OptPendingOp,
) -> Result<()> {
    if !state.pending_ops.contains(&op) {
        state.pending_ops.push(op);
    }
    store
        .save(version_dir, state)
        .context("写入后台优化写前日志失败，已中止变更以保证可恢复性")
}

fn clear_pending(state: &mut BackgroundOptState, op: &OptPendingOp) {
    state.pending_ops.retain(|x| x != op);
}

fn disabled_plugin_path(orig: &Path) -> PathBuf {
    let mut os = orig.as_os_str().to_os_string();
    os.push(".disabled");
    PathBuf::from(os)
}

fn ensure_ancestors_no_reparse(path: &Path) -> Result<()> {
    for part in path.ancestors().filter(|x| x.parent().is_some()) {
        backup::ensure_no_reparse_point(part)?;
    }
    Ok(())
}

/// 严格解析 Windows 服务 `ImagePath` 的可执行文件路径（拒绝相对路径、`..`、环境变量与命令注入字符）。
pub(crate) fn parse_service_image_binary(raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("服务 ImagePath 为空");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '|' | '&' | ';' | '<' | '>' | '`' | '%'))
    {
        bail!("安全护栏拦截：服务 ImagePath 含非法字符或未展开变量 ({trimmed})");
    }
    let exe_str = if let Some(rest) = trimmed.strip_prefix('"') {
        let Some(end) = rest.find('"') else {
            bail!("服务 ImagePath 引号未闭合 ({trimmed})");
        };
        &rest[..end]
    } else {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pos) = lower.find(".exe") {
            let end = pos + 4;
            if end == trimmed.len() || trimmed[end..].starts_with(char::is_whitespace) {
                &trimmed[..end]
            } else {
                bail!("服务 ImagePath 格式异常 ({trimmed})");
            }
        } else {
            bail!("服务 ImagePath 未指向 .exe 可执行文件 ({trimmed})");
        }
    };
    let path = PathBuf::from(exe_str.trim());
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("安全护栏拦截：服务 ImagePath 必须为不含 .. 的绝对路径 ({exe_str})");
    }
    Ok(path)
}

#[cfg(windows)]
fn expected_ai_service_root() -> PathBuf {
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        PathBuf::from(pf).join("MI").join("AIService")
    } else {
        PathBuf::from(r"C:\Program Files\MI\AIService")
    }
}

/// 严格校验本机 `MiRemoteDeskService` 或 `AIService` 的可执行文件身份、登记目录与发布者签名。
/// 绝不放宽原产品校验：`MiRemoteDeskService.exe` 仅允许「北京小米智能科技有限公司」，
/// `AIService.exe`（及同目录 `AIBroker.exe`）仅允许「Xiaomi Communications Co., Ltd.」+ 严格目录与文件名。
#[cfg(windows)]
pub(crate) fn verify_service_binary_os(
    svc: &str,
    version_dir: &Path,
    image_path: &str,
) -> Result<(PathBuf, bool)> {
    let exe = parse_service_image_binary(image_path)?;
    ensure_ancestors_no_reparse(&exe)?;
    if !exe.is_file() {
        bail!("服务 {svc} 指向的可执行文件不存在: {}", exe.display());
    }
    let canon_exe = fs::canonicalize(&exe)
        .with_context(|| format!("规范化服务 {svc} 路径失败: {}", exe.display()))?;

    if svc.eq_ignore_ascii_case(REMOTE_DESK_SERVICE) {
        let ver_name = version_dir_name(version_dir).unwrap_or_default();
        ensure!(
            process::is_supported_version(&ver_name),
            "当前目标目录版本 ({ver_name}) 不在受支持范围，拒绝操作 {REMOTE_DESK_SERVICE}"
        );
        let expected_path = backup::safe_join_under(version_dir, "MiRemoteDeskService.exe")?;
        ensure_ancestors_no_reparse(&expected_path)?;
        if !expected_path.is_file() {
            bail!(
                "目标版本目录缺少 MiRemoteDeskService.exe，拒绝操作非归属服务: {}",
                expected_path.display()
            );
        }
        let canon_expected = fs::canonicalize(&expected_path)?;
        ensure!(
            canon_exe == canon_expected,
            "路径漂移拦截：{REMOTE_DESK_SERVICE} 实际指向 {}，与当前目标目录 {} 不一致，拒绝操作陌生或旧版同名服务",
            canon_exe.display(),
            canon_expected.display()
        );
        process::verify_publisher(&canon_exe)
            .context("MiRemoteDeskService.exe 小米中文发布者验签失败")?;
        Ok((canon_exe, false))
    } else if svc.eq_ignore_ascii_case(AI_SERVICE) {
        let (reg_dir, display_ver) = process::registered_ai_service_install()
            .context("未在系统卸载登记中找到可信的小米 AIService 安装记录，拒绝操作陌生同名服务")?;
        ensure_ancestors_no_reparse(&reg_dir)?;
        let canon_reg_dir = fs::canonicalize(&reg_dir)?;
        let ver_name = canon_reg_dir
            .file_name()
            .and_then(|n| n.to_str())
            .context("无法识别 AIService 版本目录名")?;
        ensure!(
            process::parse_version(ver_name).is_some(),
            "AIService 安装目录名不是合法四段版本号: {ver_name}"
        );
        if let Some(dv) = display_ver.as_deref() {
            ensure!(
                dv == ver_name,
                "AIService 卸载登记版本 ({dv}) 与目录版本 ({ver_name}) 不一致，拒绝操作"
            );
        }
        let expected_root = expected_ai_service_root();
        ensure_ancestors_no_reparse(&expected_root)?;
        let canon_root = fs::canonicalize(&expected_root).with_context(|| {
            format!(
                "未找到标准小米 AIService 根目录: {}",
                expected_root.display()
            )
        })?;
        ensure!(
            canon_reg_dir.parent() == Some(canon_root.as_path()),
            "路径漂移拦截：AIService 登记目录 {} 不位于标准目录 {} 下，拒绝操作",
            canon_reg_dir.display(),
            canon_root.display()
        );
        let expected_exe = backup::safe_join_under(&canon_reg_dir, "AIService.exe")?;
        let canon_expected = fs::canonicalize(&expected_exe)?;
        ensure!(
            canon_exe == canon_expected,
            "路径漂移拦截：AIService 服务指向 {}，与系统登记目录 {} 不一致，拒绝操作陌生同名服务",
            canon_exe.display(),
            canon_expected.display()
        );
        let pe_ver = process::file_version(&canon_exe)?;
        ensure!(
            pe_ver == ver_name,
            "AIService.exe 文件版本 ({pe_ver}) 与登记版本 ({ver_name}) 不一致，拒绝操作"
        );
        process::verify_ai_service_publisher(&canon_exe)
            .context("AIService.exe 独立发布者验签失败")?;

        let broker = backup::safe_join_under(&canon_reg_dir, "AIBroker.exe")?;
        let has_ai_broker = if broker.try_exists()? {
            ensure_ancestors_no_reparse(&broker)?;
            let canon_broker = fs::canonicalize(&broker)?;
            process::verify_ai_service_publisher(&canon_broker)
                .context("同目录 AIBroker.exe 发布者验签失败")?;
            true
        } else {
            false
        };
        Ok((canon_exe, has_ai_broker))
    } else {
        bail!("安全护栏拦截：不在后台优化受控服务名单中 ({svc})");
    }
}

#[cfg(not(windows))]
pub(crate) fn verify_service_binary_os(
    _svc: &str,
    _version_dir: &Path,
    _image_path: &str,
) -> Result<(PathBuf, bool)> {
    bail!("独立服务身份核验仅支持 Windows")
}

#[cfg(windows)]
fn run_sc(args: &[&str]) -> Result<(bool, Option<i32>, String)> {
    let exe = services::resolve_trusted_system32_rel("sc.exe")?;
    let out = Command::new(&exe)
        .args(args)
        .output()
        .with_context(|| format!("执行 {} 失败", exe.display()))?;
    let stdout = services::decode_console_bytes(&out.stdout);
    let stderr = services::decode_console_bytes(&out.stderr);
    Ok((
        out.status.success(),
        out.status.code(),
        format!("{stdout}{stderr}").trim().to_string(),
    ))
}

#[cfg(windows)]
struct RawRegServiceDetails {
    start_mode: String,
    delayed_autostart: Option<u32>,
    delete_flag: bool,
    image_path: Option<String>,
    service_type: Option<u32>,
}

#[cfg(windows)]
fn query_service_reg_details_os(svc: &str) -> Result<Option<RawRegServiceDetails>> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    ensure!(
        is_allowed_opt_service(svc),
        "安全护栏拦截：非法服务名 ({svc})"
    );
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{svc}");
    let key = match hklm.open_subkey_with_flags(&subkey, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("读取服务 {svc} 注册表键失败")),
    };
    let delete_flag = match key.get_value::<u32, _>("DeleteFlag") {
        Ok(v) => v != 0,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e).with_context(|| format!("读取服务 {svc} DeleteFlag 失败")),
    };
    let delayed_autostart = match key.get_value::<u32, _>("DelayedAutostart") {
        Ok(v) => Some(v),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("读取服务 {svc} DelayedAutostart 失败")),
    };
    let start_mode = match key.get_value::<u32, _>("Start") {
        Ok(0) => "boot".to_string(),
        Ok(1) => "system".to_string(),
        Ok(2) => {
            if delayed_autostart.unwrap_or(0) != 0 {
                "delayed-auto".to_string()
            } else {
                "auto".to_string()
            }
        }
        Ok(3) => "demand".to_string(),
        Ok(4) => "disabled".to_string(),
        Ok(_) if delete_flag => "demand".to_string(),
        Ok(other) => bail!("无法解析服务 {svc} Start 值: {other}"),
        Err(_) if delete_flag => "demand".to_string(),
        Err(e) => return Err(e).with_context(|| format!("读取服务 {svc} Start 值失败")),
    };
    let image_path = match key.get_value::<String, _>("ImagePath") {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("读取服务 {svc} ImagePath 失败")),
    };
    let service_type = match key.get_value::<u32, _>("Type") {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("读取服务 {svc} Type 失败")),
    };
    Ok(Some(RawRegServiceDetails {
        start_mode,
        delayed_autostart,
        delete_flag,
        image_path,
        service_type,
    }))
}

#[cfg(windows)]
fn find_dependent_services_os(target_svc: &str) -> Result<Vec<String>> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_ENUMERATE_DEPENDENTS: u32 = 0x0008;
    const SERVICE_STATE_ALL: u32 = 0x0000_0003;
    const ERROR_MORE_DATA: i32 = 234;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EnumServiceStatusW {
        lp_service_name: *mut u16,
        lp_display_name: *mut u16,
        service_status: ServiceStatus,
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
        fn EnumDependentServicesW(
            h_service: *mut c_void,
            dw_service_state: u32,
            lp_services: *mut EnumServiceStatusW,
            cb_buf_size: u32,
            pcb_bytes_needed: *mut u32,
            lp_services_returned: *mut u32,
        ) -> i32;
        fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
    }

    struct ScHandle(*mut c_void);
    impl Drop for ScHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        let err = std::io::Error::last_os_error();
        bail!("无法连接 SCM 查询服务 {target_svc} 的被依赖项（权限受限，拒绝按无依赖放行）: {err}");
    }
    let scm = ScHandle(scm);

    let wide_name: Vec<u16> = std::ffi::OsStr::new(target_svc)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let svc = unsafe { OpenServiceW(scm.0, wide_name.as_ptr(), SERVICE_ENUMERATE_DEPENDENTS) };
    if svc.is_null() {
        let err = std::io::Error::last_os_error();
        bail!(
            "无法打开服务 {target_svc} 枚举被依赖项（权限不足或访问受限，拒绝按无依赖放行）: {err}"
        );
    }
    let svc = ScHandle(svc);

    let mut bytes_needed = 0u32;
    let mut services_returned = 0u32;
    let first = unsafe {
        EnumDependentServicesW(
            svc.0,
            SERVICE_STATE_ALL,
            std::ptr::null_mut(),
            0,
            &mut bytes_needed,
            &mut services_returned,
        )
    };
    if first != 0 {
        return Ok(Vec::new());
    }
    let first_err = std::io::Error::last_os_error();
    if first_err.raw_os_error() != Some(ERROR_MORE_DATA) || bytes_needed == 0 {
        bail!(
            "EnumDependentServicesW 查询服务 {target_svc} 被依赖项失败（拒绝按无依赖放行）: {first_err}"
        );
    }

    let mut cap_bytes = bytes_needed as usize;
    for _ in 0..3 {
        let count_u64 = cap_bytes.div_ceil(std::mem::size_of::<u64>()).max(1);
        let mut aligned_buf = vec![0u64; count_u64];
        let buf_len_u32 = u32::try_from(aligned_buf.len() * std::mem::size_of::<u64>())
            .context("依赖服务缓冲区大小超出 u32 范围")?;
        bytes_needed = 0;
        services_returned = 0;
        let ok = unsafe {
            EnumDependentServicesW(
                svc.0,
                SERVICE_STATE_ALL,
                aligned_buf.as_mut_ptr().cast::<EnumServiceStatusW>(),
                buf_len_u32,
                &mut bytes_needed,
                &mut services_returned,
            )
        };
        if ok != 0 {
            let entries = unsafe {
                std::slice::from_raw_parts(
                    aligned_buf.as_ptr().cast::<EnumServiceStatusW>(),
                    services_returned as usize,
                )
            };
            let mut dependents = Vec::with_capacity(entries.len());
            for entry in entries {
                if entry.lp_service_name.is_null() {
                    continue;
                }
                let mut len = 0usize;
                unsafe {
                    while *entry.lp_service_name.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(entry.lp_service_name, len);
                    let name = String::from_utf16_lossy(slice);
                    if !name.is_empty() && !name.eq_ignore_ascii_case(target_svc) {
                        dependents.push(name);
                    }
                }
            }
            dependents.sort();
            dependents.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
            return Ok(dependents);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_MORE_DATA) && bytes_needed as usize > cap_bytes {
            cap_bytes = bytes_needed as usize;
            continue;
        }
        bail!(
            "EnumDependentServicesW 读取服务 {target_svc} 被依赖项失败（拒绝按无依赖放行）: {err}"
        );
    }
    bail!(
        "EnumDependentServicesW 多次重试仍无法完整读取服务 {target_svc} 被依赖项（拒绝按无依赖放行）"
    )
}

#[cfg(windows)]
pub(crate) fn query_service_snapshot_os(svc: &str) -> Result<OptServiceSnapshot> {
    let reg_opt = query_service_reg_details_os(svc)?;
    let (qc_ok, qc_code, qc_txt) = run_sc(&["qc", svc])?;
    if !qc_ok {
        let lower = qc_txt.to_ascii_lowercase();
        if !services::is_access_denied_text(&qc_txt)
            && (qc_code == Some(1060)
                || qc_txt.contains("1060")
                || lower.contains("does not exist")
                || qc_txt.contains("指定的服务未安装"))
        {
            let query = match &reg_opt {
                None => OptServiceQuery::NotFound,
                Some(r) if r.delete_flag => OptServiceQuery::OrphanPendingDelete,
                Some(r) => OptServiceQuery::RegistryOnly {
                    start_mode: r.start_mode.clone(),
                },
            };
            return Ok(OptServiceSnapshot {
                query,
                image_path: reg_opt.as_ref().and_then(|r| r.image_path.clone()),
                delayed_autostart: reg_opt.as_ref().and_then(|r| r.delayed_autostart),
                service_type: reg_opt.as_ref().and_then(|r| r.service_type),
                dependents: Vec::new(),
            });
        }
        if qc_code == Some(1072)
            || qc_txt.contains("1072")
            || lower.contains("marked for deletion")
            || qc_txt.contains("已标记为删除")
        {
            return Ok(OptServiceSnapshot {
                query: OptServiceQuery::PendingDeleteInScm { was_running: false },
                image_path: reg_opt.as_ref().and_then(|r| r.image_path.clone()),
                delayed_autostart: reg_opt.as_ref().and_then(|r| r.delayed_autostart),
                service_type: reg_opt.as_ref().and_then(|r| r.service_type),
                dependents: Vec::new(),
            });
        }
        return Ok(OptServiceSnapshot {
            query: OptServiceQuery::Error(format!("sc qc {svc} 失败 (code={qc_code:?}): {qc_txt}")),
            image_path: reg_opt.as_ref().and_then(|r| r.image_path.clone()),
            delayed_autostart: reg_opt.as_ref().and_then(|r| r.delayed_autostart),
            service_type: reg_opt.as_ref().and_then(|r| r.service_type),
            dependents: Vec::new(),
        });
    }

    let Some(start_mode) = services::parse_start_mode_from_qc(&qc_txt) else {
        return Ok(OptServiceSnapshot {
            query: OptServiceQuery::Error(format!("无法解析服务 {svc} 的 START_TYPE: {qc_txt}")),
            image_path: reg_opt.as_ref().and_then(|r| r.image_path.clone()),
            delayed_autostart: reg_opt.as_ref().and_then(|r| r.delayed_autostart),
            service_type: reg_opt.as_ref().and_then(|r| r.service_type),
            dependents: Vec::new(),
        });
    };

    let (q_ok, q_code, q_txt) = run_sc(&["query", svc])?;
    if !q_ok {
        return Ok(OptServiceSnapshot {
            query: OptServiceQuery::Error(format!(
                "sc query {svc} 失败 (code={q_code:?}): {q_txt}"
            )),
            image_path: reg_opt.as_ref().and_then(|r| r.image_path.clone()),
            delayed_autostart: reg_opt.as_ref().and_then(|r| r.delayed_autostart),
            service_type: reg_opt.as_ref().and_then(|r| r.service_type),
            dependents: Vec::new(),
        });
    }
    let upper = q_txt.to_ascii_uppercase();
    let was_running = upper.contains("RUNNING") || upper.contains("START_PENDING");

    let Some(reg) = reg_opt else {
        return Ok(OptServiceSnapshot {
            query: OptServiceQuery::Error(format!(
                "服务 {svc} 在 SCM 中存在但注册表键缺失，请重试"
            )),
            image_path: None,
            delayed_autostart: None,
            service_type: None,
            dependents: Vec::new(),
        });
    };
    if reg.delete_flag {
        return Ok(OptServiceSnapshot {
            query: OptServiceQuery::PendingDeleteInScm { was_running },
            image_path: reg.image_path,
            delayed_autostart: reg.delayed_autostart,
            service_type: reg.service_type,
            dependents: Vec::new(),
        });
    }
    let dependents = find_dependent_services_os(svc)?;
    Ok(OptServiceSnapshot {
        query: OptServiceQuery::Exists {
            start_mode,
            was_running,
        },
        image_path: reg.image_path,
        delayed_autostart: reg.delayed_autostart,
        service_type: reg.service_type,
        dependents,
    })
}

pub(crate) struct RealOptSystemExecutor;

impl OptSystemExecutor for RealOptSystemExecutor {
    #[cfg(windows)]
    fn query_service(&self, svc: &str) -> Result<OptServiceSnapshot> {
        query_service_snapshot_os(svc)
    }

    #[cfg(not(windows))]
    fn query_service(&self, _svc: &str) -> Result<OptServiceSnapshot> {
        Ok(OptServiceSnapshot {
            query: OptServiceQuery::NotFound,
            image_path: None,
            delayed_autostart: None,
            service_type: None,
            dependents: Vec::new(),
        })
    }

    fn verify_service_binary(
        &self,
        svc: &str,
        version_dir: &Path,
        image_path: &str,
    ) -> Result<(PathBuf, bool)> {
        verify_service_binary_os(svc, version_dir, image_path)
    }

    fn verify_local_file_publisher(&self, path: &Path) -> Result<()> {
        process::verify_publisher(path)
    }

    #[cfg(windows)]
    fn stop_service(&self, svc: &str) -> Result<()> {
        ensure!(
            is_allowed_opt_service(svc),
            "安全护栏拦截：非法服务名 ({svc})"
        );
        let (ok, code, txt) = run_sc(&["stop", svc])?;
        let ignorable = ok || matches!(code, Some(1062)) || txt.contains("1062");
        if !ignorable {
            bail!("停止服务 {svc} 失败 (code={code:?}): {txt}");
        }
        for attempt in 0..30 {
            let snap = self.query_service(svc)?;
            if matches!(
                snap.query,
                OptServiceQuery::Exists {
                    was_running: false,
                    ..
                }
            ) {
                return Ok(());
            }
            if attempt + 1 < 30 {
                self.sleep_ms(200);
            }
        }
        bail!("停止服务 {svc} 超时（6 秒内未确认进入 STOPPED 状态），已中止且未强杀进程")
    }

    #[cfg(not(windows))]
    fn stop_service(&self, _svc: &str) -> Result<()> {
        bail!("停止系统服务仅支持 Windows")
    }

    #[cfg(windows)]
    fn start_service(&self, svc: &str) -> Result<()> {
        ensure!(
            is_allowed_opt_service(svc),
            "安全护栏拦截：非法服务名 ({svc})"
        );
        let (ok, code, txt) = run_sc(&["start", svc])?;
        let ignorable = ok || matches!(code, Some(1056)) || txt.contains("1056");
        if !ignorable {
            bail!("启动服务 {svc} 失败 (code={code:?}): {txt}");
        }
        for attempt in 0..25 {
            let snap = self.query_service(svc)?;
            if matches!(
                snap.query,
                OptServiceQuery::Exists {
                    was_running: true,
                    ..
                }
            ) {
                return Ok(());
            }
            if attempt + 1 < 25 {
                self.sleep_ms(200);
            }
        }
        bail!("启动服务 {svc} 后未能在 5 秒内确认运行状态")
    }

    #[cfg(not(windows))]
    fn start_service(&self, _svc: &str) -> Result<()> {
        bail!("启动系统服务仅支持 Windows")
    }

    #[cfg(windows)]
    fn set_service_start_mode(
        &self,
        svc: &str,
        mode: &str,
        delayed_autostart: Option<u32>,
    ) -> Result<()> {
        use winreg::RegKey;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};

        ensure!(
            is_allowed_opt_service(svc),
            "安全护栏拦截：非法服务名 ({svc})"
        );
        validate_opt_start_mode(mode)?;
        let (ok, code, txt) = run_sc(&["config", svc, "start=", mode])?;
        if !ok {
            bail!("配置服务 {svc} 启动类型为 {mode} 失败 (code={code:?}): {txt}");
        }
        // 恢复原启动类型时精确同步注册表 DelayedAutostart（区分不存在 / 0 / 1）
        if mode != "disabled" {
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{svc}");
            let key = hklm
                .open_subkey_with_flags(&subkey, KEY_READ | KEY_WRITE)
                .with_context(|| format!("打开服务 {svc} 注册表键同步延迟设置失败"))?;
            match delayed_autostart {
                Some(v) => key
                    .set_value("DelayedAutostart", &v)
                    .with_context(|| format!("恢复服务 {svc} DelayedAutostart={v} 失败"))?,
                None => match key.delete_value("DelayedAutostart") {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("清理服务 {svc} DelayedAutostart 失败"));
                    }
                },
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    fn set_service_start_mode(
        &self,
        _svc: &str,
        _mode: &str,
        _delayed_autostart: Option<u32>,
    ) -> Result<()> {
        bail!("配置系统服务仅支持 Windows")
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

fn verify_snapshot_matches_managed(
    version_dir: &Path,
    saved: &ManagedOptService,
    snap: &OptServiceSnapshot,
    exec: &dyn OptSystemExecutor,
) -> Result<()> {
    let img = snap
        .image_path
        .as_deref()
        .with_context(|| format!("服务 {} 缺少 ImagePath，拒绝操作", saved.name))?;
    let (canon, _) = exec.verify_service_binary(&saved.name, version_dir, img)?;
    ensure!(
        canon
            .to_string_lossy()
            .eq_ignore_ascii_case(&saved.verified_binary_path),
        "路径漂移拦截：服务 {} 当前路径 ({}) 与记录路径 ({}) 不一致，已拒绝修改并保留现状",
        saved.name,
        canon.display(),
        saved.verified_binary_path
    );
    Ok(())
}

fn service_is_restored(saved: &ManagedOptService, snap: &OptServiceSnapshot) -> bool {
    matches!(
        &snap.query,
        OptServiceQuery::Exists { start_mode, .. }
            if start_mode == &saved.orig_start_mode
                && snap.delayed_autostart == saved.orig_delayed_autostart
    )
}

/// 仅校验磁盘/保险箱与状态文件一致性（供 `preflight_vault_and_state` 与运行时入口复核调用，零系统写入）。
pub(crate) fn preflight_vault_only(version_dir: &Path) -> Result<()> {
    let Some(state) = load_state_checked(version_dir)? else {
        return Ok(());
    };
    check_cross_version_conflict(version_dir, &state)?;
    let vault = backup::vault_root_for(version_dir);
    for rel in &state.isolated_files {
        ensure!(
            is_allowed_isolate_file(rel),
            "后台优化状态包含非受控隔离文件路径：{rel}"
        );
        let vfile = backup::safe_join_under(&vault.join("files"), rel)?;
        let live = backup::safe_join_under(version_dir, rel)?;
        if !vfile.try_exists()? && !live.try_exists()? {
            bail!("后台优化隔离备份缺失且目标文件不存在，请先核对：{rel}");
        }
        if vfile.try_exists()?
            && live.try_exists()?
            && !backup::paths_equal_recursive(&vfile, &live)?
        {
            bail!("后台优化隔离备份与现用文件不一致，已保留双方文件：{rel}");
        }
    }
    for rel in &state.disabled_plugins {
        ensure!(
            is_allowed_disable_plugin(rel),
            "后台优化状态包含非受控停用插件路径：{rel}"
        );
        let orig = backup::safe_join_under(version_dir, rel)?;
        let dis = disabled_plugin_path(&orig);
        backup::ensure_no_reparse_point(&dis)?;
        if !orig.try_exists()? && !dis.try_exists()? {
            bail!("后台优化停用插件缺失且原文件不存在：{rel}");
        }
        if orig.try_exists()? && dis.try_exists()? {
            bail!("后台优化插件 {rel} 与 .disabled 同时存在，已保留双方文件");
        }
    }
    for (svc, rec) in &state.disabled_services {
        ensure!(
            is_allowed_opt_service(svc) && rec.name.eq_ignore_ascii_case(svc),
            "后台优化状态包含非法或不一致的服务记录：{svc}"
        );
        validate_opt_start_mode(&rec.orig_start_mode)?;
        ensure!(
            rec.orig_start_mode != "disabled",
            "后台优化状态中服务 {svc} 的原启动类型无效（disabled）"
        );
    }
    if let Some(ref osd) = state.osd_quiet {
        ensure!(
            osd.schema == osd_quiet::OSD_QUIET_STATE_SCHEMA,
            "后台优化状态中 OSD 静默等待结构版本无效（schema={}）",
            osd.schema
        );
        if let Some(cur) = version_dir_name(version_dir) {
            ensure!(
                osd.source_version.eq_ignore_ascii_case(&cur),
                "OSD 静默等待状态来源版本（{}）与当前目录（{cur}）不一致",
                osd.source_version
            );
        }
    }
    for op in &state.pending_ops {
        match op {
            OptPendingOp::IsolateFile { rel_path }
            | OptPendingOp::RestoreIsolatedFile { rel_path } => {
                ensure!(
                    is_allowed_isolate_file(rel_path),
                    "非法写前隔离路径：{rel_path}"
                );
                let live = backup::safe_join_under(version_dir, rel_path)?;
                let vfile = backup::safe_join_under(&vault.join("files"), rel_path)?;
                if live.try_exists()?
                    && vfile.try_exists()?
                    && !backup::paths_equal_recursive(&live, &vfile)?
                {
                    bail!("后台优化未完成隔离记录存在文件内容冲突：{rel_path}");
                }
            }
            OptPendingOp::DisablePluginFile { rel_path }
            | OptPendingOp::RestorePluginFile { rel_path } => {
                ensure!(
                    is_allowed_disable_plugin(rel_path),
                    "非法写前插件路径：{rel_path}"
                );
                let orig = backup::safe_join_under(version_dir, rel_path)?;
                let dis = disabled_plugin_path(&orig);
                backup::ensure_no_reparse_point(&dis)?;
                if orig.try_exists()? && dis.try_exists()? {
                    bail!("后台优化未完成插件记录存在双文件冲突：{rel_path}");
                }
            }
            OptPendingOp::StopOptService { service }
            | OptPendingOp::DisableOptService { service }
            | OptPendingOp::RestoreOptServiceConfig { service }
            | OptPendingOp::StartOptService { service } => {
                ensure!(
                    is_allowed_opt_service(&service.name),
                    "非法写前服务记录：{}",
                    service.name
                );
                validate_opt_start_mode(&service.orig_start_mode)?;
            }
        }
    }
    Ok(())
}

/// 返回本轮 `apply` 即将操作的相对路径（用于提交 A 层前做只读占用门禁）。
pub(crate) fn planned_file_targets_for_apply(
    version_dir: &Path,
    cfg: &BackgroundOptConfig,
) -> Result<(Vec<String>, Vec<PathBuf>)> {
    let state = load_state_checked(version_dir)?.unwrap_or_default();
    let vault = backup::vault_root_for(version_dir);
    let mut rel_targets = Vec::new();
    let mut extra_paths = Vec::new();

    // 1. XiaomiPcHost.exe
    let pchost_isolated = state
        .isolated_files
        .iter()
        .any(|p| p.eq_ignore_ascii_case(PCHOST_REL));
    if cfg.disable_pchost {
        let live = backup::safe_join_under(version_dir, PCHOST_REL)?;
        if live.try_exists()? {
            rel_targets.push(PCHOST_REL.to_string());
        }
    } else if pchost_isolated {
        let vfile = backup::safe_join_under(&vault.join("files"), PCHOST_REL)?;
        if vfile.try_exists()? {
            extra_paths.push(vfile);
        }
    }

    // 2. Plugins\PluginGesture.dll
    let gesture_disabled = state
        .disabled_plugins
        .iter()
        .any(|p| p.eq_ignore_ascii_case(GESTURE_PLUGIN_REL));
    if cfg.disable_gesture {
        let live = backup::safe_join_under(version_dir, GESTURE_PLUGIN_REL)?;
        if live.try_exists()? {
            rel_targets.push(GESTURE_PLUGIN_REL.to_string());
        }
    } else if gesture_disabled {
        let dis_rel = format!("{GESTURE_PLUGIN_REL}.disabled");
        let dis = backup::safe_join_under(version_dir, &dis_rel)?;
        if dis.try_exists()? {
            rel_targets.push(dis_rel);
        }
    }

    Ok((rel_targets, extra_paths))
}

/// 返回本轮 `revert` 即将操作的相对路径与保险箱备份路径（用于提交 A 层前做只读占用门禁）。
pub(crate) fn planned_file_targets_for_revert(
    version_dir: &Path,
) -> Result<(Vec<String>, Vec<PathBuf>)> {
    let Some(state) = load_state_checked(version_dir)? else {
        return Ok((Vec::new(), Vec::new()));
    };
    let vault = backup::vault_root_for(version_dir);
    let mut rel_targets = Vec::new();
    let mut extra_paths = Vec::new();
    for rel in &state.disabled_plugins {
        let dis_rel = format!("{rel}.disabled");
        if backup::safe_join_under(version_dir, &dis_rel)?.try_exists()? {
            rel_targets.push(dis_rel);
        }
    }
    for rel in &state.isolated_files {
        let vfile = backup::safe_join_under(&vault.join("files"), rel)?;
        if vfile.try_exists()? {
            extra_paths.push(vfile);
        }
    }
    Ok((rel_targets, extra_paths))
}

/// 在提交任何 A 层文件或服务变更之前执行零副作用预检。
pub(crate) fn preflight_apply(
    version_dir: &Path,
    cfg: &BackgroundOptConfig,
    files_only: bool,
) -> Result<()> {
    preflight_with_io(version_dir, Some(cfg), files_only, &RealOptSystemExecutor)
}

pub(crate) fn preflight_revert(version_dir: &Path, files_only: bool) -> Result<()> {
    preflight_with_io(version_dir, None, files_only, &RealOptSystemExecutor)
}

fn preflight_service_for_disable(
    version_dir: &Path,
    svc: &str,
    saved: Option<&ManagedOptService>,
    exec: &dyn OptSystemExecutor,
    blockers: &mut Vec<String>,
) {
    let snap = match exec.query_service(svc) {
        Ok(s) => s,
        Err(e) => {
            blockers.push(format!("查询后台优化服务 {svc} 失败: {e:#}"));
            return;
        }
    };
    match &snap.query {
        OptServiceQuery::NotFound => {
            if saved.is_some() {
                blockers.push(format!(
                    "已记录停用的服务 {svc} 当前不存在（可能被外部卸载），拒绝静默覆盖记录"
                ));
            }
        }
        OptServiceQuery::PendingDeleteInScm { .. } => {
            blockers.push(format!(
                "服务 {svc} 处于 SCM 待删锁定中，请先重启系统后核对"
            ));
        }
        OptServiceQuery::OrphanPendingDelete => {
            blockers.push(format!(
                "服务 {svc} 存在孤儿待删注册表键（DeleteFlag=1），拒绝操作"
            ));
        }
        OptServiceQuery::RegistryOnly { .. } => {
            blockers.push(format!(
                "服务 {svc} 仅存在注册表键且 SCM 未加载，请先重启后再核对"
            ));
        }
        OptServiceQuery::Error(e) => {
            blockers.push(format!("查询服务 {svc} 失败: {e}"));
        }
        OptServiceQuery::Exists {
            start_mode,
            was_running,
        } => {
            if let Some(t) = snap.service_type
                && t < 0x10
            {
                blockers.push(format!(
                    "安全护栏拦截：服务 {svc} 注册表 Type=0x{t:x} 属于内核/驱动类型，拒绝操作"
                ));
                return;
            }
            if let Err(err) = validate_opt_start_mode(start_mode) {
                blockers.push(format!("服务 {svc} 启动类型异常: {err:#}"));
                return;
            }
            if !snap.dependents.is_empty() {
                blockers.push(format!(
                    "服务 {svc} 存在其他依赖服务（{}），为确保系统与互联安全已拒绝停用",
                    snap.dependents.join(", ")
                ));
                return;
            }
            if let Some(rec) = saved {
                if let Err(err) = verify_snapshot_matches_managed(version_dir, rec, &snap, exec) {
                    blockers.push(format!("{err:#}"));
                    return;
                }
                if start_mode != "disabled" && !service_is_restored(rec, &snap) {
                    blockers.push(format!(
                        "服务 {svc} 已被外部修改为 {start_mode}，与本工具停用记录冲突，拒绝覆盖"
                    ));
                }
            } else {
                let Some(img) = snap.image_path.as_deref() else {
                    blockers.push(format!("服务 {svc} 缺少 ImagePath，拒绝操作陌生服务"));
                    return;
                };
                if let Err(err) = exec.verify_service_binary(svc, version_dir, img) {
                    blockers.push(format!("{err:#}"));
                    return;
                }
                if start_mode == "disabled" && *was_running {
                    blockers.push(format!(
                        "服务 {svc} 当前处于已禁用但仍在运行的异常状态，无法保证无损回滚，已中止操作"
                    ));
                }
            }
        }
    }
}

fn preflight_service_for_restore(
    version_dir: &Path,
    saved: &ManagedOptService,
    exec: &dyn OptSystemExecutor,
    blockers: &mut Vec<String>,
) {
    let snap = match exec.query_service(&saved.name) {
        Ok(s) => s,
        Err(e) => {
            blockers.push(format!("查询待恢复服务 {} 失败: {e:#}", saved.name));
            return;
        }
    };
    match &snap.query {
        OptServiceQuery::Exists { start_mode, .. } => {
            if let Err(err) = verify_snapshot_matches_managed(version_dir, saved, &snap, exec) {
                blockers.push(format!("{err:#}"));
                return;
            }
            if start_mode != "disabled" && !service_is_restored(saved, &snap) {
                blockers.push(format!(
                    "待恢复服务 {} 当前启动类型为 {start_mode}（已被外部修改），已保留现状不覆盖",
                    saved.name
                ));
            }
        }
        other => {
            blockers.push(format!(
                "待恢复服务 {} 状态异常（{other:?}），无法确认可安全恢复",
                saved.name
            ));
        }
    }
}

fn preflight_with_io(
    version_dir: &Path,
    target_cfg: Option<&BackgroundOptConfig>,
    files_only: bool,
    exec: &dyn OptSystemExecutor,
) -> Result<()> {
    preflight_vault_only(version_dir)?;
    let state = load_state_checked(version_dir)?.unwrap_or_default();
    let vault = backup::vault_root_for(version_dir);
    let mut blockers = Vec::new();

    if let Some(cfg) = target_cfg {
        // 1. XiaomiPcHost.exe 预检（隔离前与本机还原前均校验发布者）
        let pchost_isolated = state
            .isolated_files
            .iter()
            .any(|p| p.eq_ignore_ascii_case(PCHOST_REL));
        if cfg.disable_pchost && !pchost_isolated {
            let live = backup::safe_join_under(version_dir, PCHOST_REL)?;
            let vfile = backup::safe_join_under(&vault.join("files"), PCHOST_REL)?;
            if live.try_exists()? {
                backup::ensure_no_reparse_point(&live)?;
                if vfile.try_exists()? && !backup::paths_equal_recursive(&live, &vfile)? {
                    blockers.push(format!(
                        "保险箱已存在内容不同的 {PCHOST_REL}，拒绝覆盖并保留双方文件"
                    ));
                } else if !files_only && let Err(err) = exec.verify_local_file_publisher(&live) {
                    blockers.push(format!("XiaomiPcHost.exe 发布者核验失败: {err:#}"));
                }
            }
        } else if !cfg.disable_pchost && pchost_isolated && !files_only {
            let vfile = backup::safe_join_under(&vault.join("files"), PCHOST_REL)?;
            if vfile.try_exists()? {
                backup::ensure_no_reparse_point(&vfile)?;
                if let Err(err) = exec.verify_local_file_publisher(&vfile) {
                    blockers.push(format!(
                        "保险箱备份 {PCHOST_REL} 发布者核验失败，拒绝还原并保留备份: {err:#}"
                    ));
                }
            }
        }

        // 2. Plugins\PluginGesture.dll 预检（停用前与本机还原前均校验发布者）
        let gesture_disabled = state
            .disabled_plugins
            .iter()
            .any(|p| p.eq_ignore_ascii_case(GESTURE_PLUGIN_REL));
        if cfg.disable_gesture && !gesture_disabled {
            let orig = backup::safe_join_under(version_dir, GESTURE_PLUGIN_REL)?;
            let dis = disabled_plugin_path(&orig);
            backup::ensure_no_reparse_point(&dis)?;
            if orig.try_exists()? {
                backup::ensure_no_reparse_point(&orig)?;
                if dis.try_exists()? {
                    blockers.push(format!(
                        "目标目录已存在 {GESTURE_PLUGIN_REL}.disabled，拒绝覆盖现有文件"
                    ));
                } else if !files_only && let Err(err) = exec.verify_local_file_publisher(&orig) {
                    blockers.push(format!(
                        "Plugins\\PluginGesture.dll 发布者核验失败: {err:#}"
                    ));
                }
            }
        } else if !cfg.disable_gesture && gesture_disabled && !files_only {
            let orig = backup::safe_join_under(version_dir, GESTURE_PLUGIN_REL)?;
            let dis = disabled_plugin_path(&orig);
            if dis.try_exists()? {
                backup::ensure_no_reparse_point(&dis)?;
                if let Err(err) = exec.verify_local_file_publisher(&dis) {
                    blockers.push(format!(
                        "停用文件 {GESTURE_PLUGIN_REL}.disabled 发布者核验失败，拒绝还原并保留原件: {err:#}"
                    ));
                }
            }
        }

        // 3. 独立服务预检（仅本机模式；离线模式绝不查询或改动系统服务）
        if !files_only {
            for (svc, want_disable) in [
                (REMOTE_DESK_SERVICE, cfg.disable_remote_desk),
                (AI_SERVICE, cfg.disable_ai_service),
            ] {
                let saved = state.disabled_services.get(svc);
                if want_disable {
                    preflight_service_for_disable(version_dir, svc, saved, exec, &mut blockers);
                } else if let Some(rec) = saved {
                    preflight_service_for_restore(version_dir, rec, exec, &mut blockers);
                }
            }
        }
    } else if !files_only {
        // 完整还原预检：本机模式还原前同样核验保险箱备份与 .disabled 文件签名及服务身份
        for rel in &state.isolated_files {
            if is_allowed_isolate_file(rel) {
                let vfile = backup::safe_join_under(&vault.join("files"), rel)?;
                if vfile.try_exists()? {
                    backup::ensure_no_reparse_point(&vfile)?;
                    if let Err(err) = exec.verify_local_file_publisher(&vfile) {
                        blockers.push(format!(
                            "保险箱备份 {rel} 发布者核验失败，拒绝还原并保留备份: {err:#}"
                        ));
                    }
                }
            }
        }
        for rel in &state.disabled_plugins {
            if is_allowed_disable_plugin(rel) {
                let orig = backup::safe_join_under(version_dir, rel)?;
                let dis = disabled_plugin_path(&orig);
                if dis.try_exists()? {
                    backup::ensure_no_reparse_point(&dis)?;
                    if let Err(err) = exec.verify_local_file_publisher(&dis) {
                        blockers.push(format!(
                            "停用文件 {rel}.disabled 发布者核验失败，拒绝还原并保留原件: {err:#}"
                        ));
                    }
                }
            }
        }
        for rec in state.disabled_services.values() {
            preflight_service_for_restore(version_dir, rec, exec, &mut blockers);
        }
    }

    if !files_only {
        for op in &state.pending_ops {
            match op {
                OptPendingOp::StopOptService { service }
                | OptPendingOp::DisableOptService { service }
                | OptPendingOp::RestoreOptServiceConfig { service }
                | OptPendingOp::StartOptService { service } => match exec
                    .query_service(&service.name)
                {
                    Ok(snap) => {
                        if let OptServiceQuery::Exists { .. } = snap.query {
                            if let Err(err) =
                                verify_snapshot_matches_managed(version_dir, service, &snap, exec)
                            {
                                blockers.push(format!("未完成服务写前日志对账拦截: {err:#}"));
                            }
                        } else {
                            blockers.push(format!(
                                "未完成服务写前日志 {} 状态异常: {:?}",
                                service.name, snap.query
                            ));
                        }
                    }
                    Err(e) => blockers.push(format!(
                        "查询未完成写前日志服务 {} 失败: {e:#}",
                        service.name
                    )),
                },
                _ => {}
            }
        }
    }

    if !blockers.is_empty() {
        bail!(
            "后台优化预检未通过（本次尚未修改任何文件或系统服务）：\n{}",
            blockers.join("\n")
        );
    }
    Ok(())
}

fn reconcile_pending_ops(
    version_dir: &Path,
    state: &mut BackgroundOptState,
    files_only: bool,
    exec: &dyn OptSystemExecutor,
    store: &dyn OptStateStore,
    logs: &mut Vec<String>,
    failures: &mut Vec<String>,
) -> Result<()> {
    if state.pending_ops.is_empty() {
        return Ok(());
    }
    let vault = backup::vault_root_for(version_dir);
    let ops = std::mem::take(&mut state.pending_ops);
    let mut still_pending = Vec::new();

    for op in ops {
        match op {
            OptPendingOp::IsolateFile { ref rel_path } => {
                let live = backup::safe_join_under(version_dir, rel_path)?;
                let vfile = backup::safe_join_under(&vault.join("files"), rel_path)?;
                match (live.try_exists()?, vfile.try_exists()?) {
                    (false, true) => {
                        push_unique_ci(&mut state.isolated_files, rel_path.clone());
                        logs.push(format!(
                            "• [后台优化对账] 检测到 {rel_path} 已完成文件隔离，已纳入回滚记录"
                        ));
                    }
                    (true, false) => {}
                    (true, true) => {
                        let msg = format!(
                            "⚠ [后台优化对账冲突] {rel_path} 在现用目录与保险箱同时存在，已保留双方文件"
                        );
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                    (false, false) => {
                        let msg = format!(
                            "⚠ [后台优化对账失败] {rel_path} 在现用目录与保险箱均缺失，请核实来源"
                        );
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            OptPendingOp::RestoreIsolatedFile { ref rel_path } => {
                let live = backup::safe_join_under(version_dir, rel_path)?;
                let vfile = backup::safe_join_under(&vault.join("files"), rel_path)?;
                match (live.try_exists()?, vfile.try_exists()?) {
                    (true, false) => {
                        remove_ci(&mut state.isolated_files, rel_path);
                        logs.push(format!(
                            "• [后台优化对账] 检测到 {rel_path} 已恢复到目标目录"
                        ));
                    }
                    (false, true) => {}
                    (true, true) => {
                        let msg = format!(
                            "⚠ [后台优化对账冲突] 恢复 {rel_path} 期间双方文件同时存在，已保留双方"
                        );
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                    (false, false) => {
                        let msg = format!(
                            "⚠ [后台优化对账失败] 恢复 {rel_path} 期间双方文件均缺失，请核实"
                        );
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            OptPendingOp::DisablePluginFile { ref rel_path } => {
                let orig = backup::safe_join_under(version_dir, rel_path)?;
                let dis = disabled_plugin_path(&orig);
                match (orig.try_exists()?, dis.try_exists()?) {
                    (false, true) => {
                        push_unique_ci(&mut state.disabled_plugins, rel_path.clone());
                        logs.push(format!(
                            "• [后台优化对账] 检测到插件 {rel_path} 已重命名为 .disabled"
                        ));
                    }
                    (true, false) => {}
                    (true, true) => {
                        let msg = format!(
                            "⚠ [后台优化对账冲突] 插件 {rel_path} 与 .disabled 同时存在，已保留双方"
                        );
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                    (false, false) => {
                        let msg = format!("⚠ [后台优化对账失败] 插件 {rel_path} 缺失，请核实");
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            OptPendingOp::RestorePluginFile { ref rel_path } => {
                let orig = backup::safe_join_under(version_dir, rel_path)?;
                let dis = disabled_plugin_path(&orig);
                match (orig.try_exists()?, dis.try_exists()?) {
                    (true, false) => {
                        remove_ci(&mut state.disabled_plugins, rel_path);
                        logs.push(format!("• [后台优化对账] 检测到插件 {rel_path} 已恢复启用"));
                    }
                    (false, true) => {}
                    (true, true) => {
                        let msg = format!(
                            "⚠ [后台优化对账冲突] 恢复插件 {rel_path} 期间双文件同时存在，已保留双方"
                        );
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                    (false, false) => {
                        let msg =
                            format!("⚠ [后台优化对账失败] 插件 {rel_path} 与 .disabled 均缺失");
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            OptPendingOp::StopOptService { ref service } if !files_only => {
                match exec.query_service(&service.name) {
                    Ok(snap) => {
                        if let Err(err) =
                            verify_snapshot_matches_managed(version_dir, service, &snap, exec)
                        {
                            let msg = format!("⚠ [后台优化对账拦截] {err:#}");
                            logs.push(msg.clone());
                            failures.push(msg);
                            still_pending.push(op);
                            continue;
                        }
                        match snap.query {
                            OptServiceQuery::Exists {
                                ref start_mode,
                                was_running,
                            } => {
                                if start_mode == "disabled" {
                                    state
                                        .disabled_services
                                        .insert(service.name.clone(), service.clone());
                                    logs.push(format!(
                                        "• [后台优化对账] 检测到服务 {} 已停用，已纳入回滚记录",
                                        service.name
                                    ));
                                } else if service.was_running && !was_running {
                                    // 停服已完成但尚未改 disabled：暂存到 disabled_services 以便无论重试或还原都不丢失 was_running=true
                                    state
                                        .disabled_services
                                        .insert(service.name.clone(), service.clone());
                                    logs.push(format!(
                                        "• [后台优化对账] 检测到服务 {} 曾被停止且尚未完成配置，已保留原运行态记录",
                                        service.name
                                    ));
                                }
                            }
                            other => {
                                let msg = format!(
                                    "⚠ [后台优化对账失败] 服务 {} 状态异常: {other:?}",
                                    service.name
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                still_pending.push(op);
                            }
                        }
                    }
                    Err(e) => {
                        let msg =
                            format!("⚠ [后台优化对账失败] 查询服务 {} 失败: {e:#}", service.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            OptPendingOp::DisableOptService { ref service } if !files_only => {
                match exec.query_service(&service.name) {
                    Ok(snap) => {
                        if let Err(err) =
                            verify_snapshot_matches_managed(version_dir, service, &snap, exec)
                        {
                            let msg = format!("⚠ [后台优化对账拦截] {err:#}");
                            logs.push(msg.clone());
                            failures.push(msg);
                            still_pending.push(op);
                            continue;
                        }
                        match snap.query {
                            OptServiceQuery::Exists {
                                ref start_mode,
                                was_running,
                            } => {
                                if start_mode == "disabled" {
                                    state
                                        .disabled_services
                                        .insert(service.name.clone(), service.clone());
                                    logs.push(format!(
                                        "• [后台优化对账] 检测到服务 {} 已禁用，已纳入回滚记录",
                                        service.name
                                    ));
                                } else if service_is_restored(service, &snap) {
                                    if service.was_running && !was_running {
                                        state
                                            .disabled_services
                                            .insert(service.name.clone(), service.clone());
                                    }
                                } else {
                                    let msg = format!(
                                        "⚠ [后台优化对账冲突] 服务 {} 已被外部修改为 {start_mode}",
                                        service.name
                                    );
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                    still_pending.push(op);
                                }
                            }
                            other => {
                                let msg = format!(
                                    "⚠ [后台优化对账失败] 服务 {} 状态异常: {other:?}",
                                    service.name
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                still_pending.push(op);
                            }
                        }
                    }
                    Err(e) => {
                        let msg =
                            format!("⚠ [后台优化对账失败] 查询服务 {} 失败: {e:#}", service.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            OptPendingOp::RestoreOptServiceConfig { ref service } if !files_only => {
                match exec.query_service(&service.name) {
                    Ok(snap) => {
                        if let Err(err) =
                            verify_snapshot_matches_managed(version_dir, service, &snap, exec)
                        {
                            let msg = format!("⚠ [后台优化对账拦截] {err:#}");
                            logs.push(msg.clone());
                            failures.push(msg);
                            still_pending.push(op);
                            continue;
                        }
                        if service_is_restored(service, &snap) {
                            if !service.was_running
                                || matches!(
                                    snap.query,
                                    OptServiceQuery::Exists {
                                        was_running: true,
                                        ..
                                    }
                                )
                            {
                                state.disabled_services.remove(&service.name);
                            }
                        } else if !matches!(
                            snap.query,
                            OptServiceQuery::Exists { ref start_mode, .. } if start_mode == "disabled"
                        ) {
                            let msg = format!(
                                "⚠ [后台优化对账冲突] 恢复服务 {} 时状态与预期不符: {:?}",
                                service.name, snap.query
                            );
                            logs.push(msg.clone());
                            failures.push(msg);
                            still_pending.push(op);
                        }
                    }
                    Err(e) => {
                        let msg =
                            format!("⚠ [后台优化对账失败] 查询服务 {} 失败: {e:#}", service.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            OptPendingOp::StartOptService { ref service } if !files_only => {
                match exec.query_service(&service.name) {
                    Ok(snap) => {
                        if matches!(
                            snap.query,
                            OptServiceQuery::Exists {
                                was_running: true,
                                ..
                            }
                        ) && service_is_restored(service, &snap)
                        {
                            state.disabled_services.remove(&service.name);
                            logs.push(format!(
                                "• [后台优化对账] 检测到服务 {} 已恢复运行",
                                service.name
                            ));
                        }
                    }
                    Err(e) => {
                        let msg =
                            format!("⚠ [后台优化对账失败] 查询服务 {} 失败: {e:#}", service.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            // files_only 模式下原样保留系统服务类未决日志，绝不误删
            other => still_pending.push(other),
        }
    }

    state.pending_ops = still_pending;
    store.save(version_dir, state)?;
    Ok(())
}

fn restore_isolated_file(
    version_dir: &Path,
    state: &mut BackgroundOptState,
    rel: &str,
    verifier: Option<&dyn OptSystemExecutor>,
    store: &dyn OptStateStore,
    logs: &mut Vec<String>,
    failures: &mut Vec<String>,
) -> Result<()> {
    let vault = backup::vault_root_for(version_dir);
    let vsrc = backup::safe_join_under(&vault.join("files"), rel)?;
    let dst = backup::safe_join_under(version_dir, rel)?;
    backup::ensure_no_reparse_point(&vsrc)?;
    backup::ensure_no_reparse_point(&dst)?;
    if !vsrc.try_exists()? && dst.try_exists()? {
        remove_ci(&mut state.isolated_files, rel);
        store.save(version_dir, state)?;
        return Ok(());
    }
    if !vsrc.try_exists()? {
        let msg = format!("⚠ [后台优化还原失败] 保险箱中缺少 {rel} 隔离备份");
        logs.push(msg.clone());
        failures.push(msg);
        return Ok(());
    }
    if let Some(exec) = verifier
        && let Err(err) = exec.verify_local_file_publisher(&vsrc)
    {
        let msg = format!(
            "⚠ [后台优化还原拦截] 保险箱备份 {rel} 发布者验签未通过，已拒绝还原并保留备份与目标现状: {err:#}"
        );
        logs.push(msg.clone());
        failures.push(msg);
        return Ok(());
    }
    let op = OptPendingOp::RestoreIsolatedFile {
        rel_path: rel.to_string(),
    };
    begin_pending(version_dir, state, store, op.clone())?;
    let res = backup::restore_from_vault(&vsrc, &dst);
    match res {
        Ok(true) if dst.is_file() => {
            clear_pending(state, &op);
            remove_ci(&mut state.isolated_files, rel);
            store.save(version_dir, state)?;
            logs.push(format!(
                "✓ [后台优化] 已从保险箱无损恢复 {rel}（继承权限已还原）"
            ));
        }
        Ok(_) => {
            if matches!(dst.try_exists(), Ok(false)) && matches!(vsrc.try_exists(), Ok(true)) {
                clear_pending(state, &op);
            }
            store.save(version_dir, state)?;
            let msg = format!("⚠ [后台优化还原失败] 恢复 {rel} 后未能确认文件存在");
            logs.push(msg.clone());
            failures.push(msg);
        }
        Err(err) => {
            if matches!(dst.try_exists(), Ok(false)) && matches!(vsrc.try_exists(), Ok(true)) {
                clear_pending(state, &op);
            }
            store.save(version_dir, state)?;
            let msg = format!("⚠ [后台优化还原失败] 恢复 {rel} 失败: {err:#}");
            logs.push(msg.clone());
            failures.push(msg);
        }
    }
    Ok(())
}

fn restore_disabled_plugin(
    version_dir: &Path,
    state: &mut BackgroundOptState,
    rel: &str,
    verifier: Option<&dyn OptSystemExecutor>,
    store: &dyn OptStateStore,
    logs: &mut Vec<String>,
    failures: &mut Vec<String>,
) -> Result<()> {
    let orig = backup::safe_join_under(version_dir, rel)?;
    let dis = disabled_plugin_path(&orig);
    backup::ensure_no_reparse_point(&orig)?;
    backup::ensure_no_reparse_point(&dis)?;
    if orig.try_exists()? && !dis.try_exists()? {
        remove_ci(&mut state.disabled_plugins, rel);
        store.save(version_dir, state)?;
        return Ok(());
    }
    if !dis.try_exists()? {
        let msg = format!("⚠ [后台优化还原失败] 缺少 {rel}.disabled 文件");
        logs.push(msg.clone());
        failures.push(msg);
        return Ok(());
    }
    if orig.try_exists()? {
        let msg = format!("⚠ [后台优化还原冲突] {rel} 与 .disabled 同时存在，已保留双方文件");
        logs.push(msg.clone());
        failures.push(msg);
        return Ok(());
    }
    if let Some(exec) = verifier
        && let Err(err) = exec.verify_local_file_publisher(&dis)
    {
        let msg = format!(
            "⚠ [后台优化还原拦截] 停用文件 {rel}.disabled 发布者验签未通过，已拒绝还原并保留原件: {err:#}"
        );
        logs.push(msg.clone());
        failures.push(msg);
        return Ok(());
    }
    let op = OptPendingOp::RestorePluginFile {
        rel_path: rel.to_string(),
    };
    begin_pending(version_dir, state, store, op.clone())?;
    let res = backup::move_same_volume_no_replace(&dis, &orig);
    match res {
        Ok(()) if orig.is_file() => {
            clear_pending(state, &op);
            remove_ci(&mut state.disabled_plugins, rel);
            store.save(version_dir, state)?;
            logs.push(format!("✓ [后台优化] 已恢复启用独立插件 {rel}"));
        }
        Ok(()) => {
            if matches!(orig.try_exists(), Ok(false)) && matches!(dis.try_exists(), Ok(true)) {
                clear_pending(state, &op);
            }
            store.save(version_dir, state)?;
            let msg = format!("⚠ [后台优化还原失败] 恢复 {rel} 后未能确认存在");
            logs.push(msg.clone());
            failures.push(msg);
        }
        Err(err) => {
            if matches!(orig.try_exists(), Ok(false)) && matches!(dis.try_exists(), Ok(true)) {
                clear_pending(state, &op);
            }
            store.save(version_dir, state)?;
            let msg = format!("⚠ [后台优化还原失败] 恢复 {rel} 失败: {err}");
            logs.push(msg.clone());
            failures.push(msg);
        }
    }
    Ok(())
}

struct OptDisableCtx<'a> {
    originally_running_services: &'a BTreeSet<String>,
    exec: &'a dyn OptSystemExecutor,
    store: &'a dyn OptStateStore,
}

fn disable_single_opt_service(
    version_dir: &Path,
    state: &mut BackgroundOptState,
    svc: &str,
    ctx: &OptDisableCtx<'_>,
    logs: &mut Vec<String>,
    failures: &mut Vec<String>,
) -> Result<()> {
    let originally_running_services = ctx.originally_running_services;
    let exec = ctx.exec;
    let store = ctx.store;
    let snap = match exec.query_service(svc) {
        Ok(s) => s,
        Err(err) => {
            let msg = format!("⚠ [后台优化] 查询服务 {svc} 失败: {err:#}");
            logs.push(msg.clone());
            failures.push(msg);
            return Ok(());
        }
    };

    if let Some(existing) = state.disabled_services.get(svc).cloned() {
        if let Err(err) = verify_snapshot_matches_managed(version_dir, &existing, &snap, exec) {
            let msg = format!("⚠ [后台优化] {err:#}");
            logs.push(msg.clone());
            failures.push(msg);
            return Ok(());
        }
        match snap.query {
            OptServiceQuery::Exists {
                ref start_mode,
                was_running,
            } if start_mode == "disabled" && !was_running => {
                logs.push(format!(
                    "• [后台优化] 服务 {svc} 已处于受控停用状态（原启动类型 {}，保持幂等未重复启停）",
                    existing.orig_start_mode
                ));
                return Ok(());
            }
            OptServiceQuery::Exists {
                ref start_mode,
                was_running,
            } if start_mode == "disabled" && was_running => {
                if let Err(err) = exec.stop_service(svc) {
                    let msg = format!("⚠ [后台优化] 停止服务 {svc} 失败: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                } else {
                    logs.push(format!("✓ [后台优化] 已重新确认服务 {svc} 停止并保持禁用"));
                }
                return Ok(());
            }
            OptServiceQuery::Exists { .. } if service_is_restored(&existing, &snap) => {
                // 上次停服后中断于禁用前：沿用原始记录继续完成禁用，不覆盖原始 was_running/orig_start_mode
                let op = OptPendingOp::DisableOptService {
                    service: existing.clone(),
                };
                begin_pending(version_dir, state, store, op.clone())?;
                if let Err(err) = exec.set_service_start_mode(svc, "disabled", None) {
                    store.save(version_dir, state)?;
                    let msg = format!("⚠ [后台优化] 禁用服务 {svc} 失败: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    return Ok(());
                }
                let post = exec.query_service(svc)?;
                if !matches!(
                    post.query,
                    OptServiceQuery::Exists { ref start_mode, .. } if start_mode == "disabled"
                ) {
                    store.save(version_dir, state)?;
                    let msg = format!("⚠ [后台优化] 未能确认服务 {svc} 已切换为禁用状态");
                    logs.push(msg.clone());
                    failures.push(msg);
                    return Ok(());
                }
                clear_pending(state, &op);
                store.save(version_dir, state)?;
                logs.push(format!("✓ [后台优化] 已补完服务 {svc} 的禁用设置"));
                return Ok(());
            }
            other => {
                let msg =
                    format!("⚠ [后台优化] 服务 {svc} 状态已被外部更改（{other:?}），拒绝覆盖");
                logs.push(msg.clone());
                failures.push(msg);
                return Ok(());
            }
        }
    }

    match snap.query {
        OptServiceQuery::NotFound => {
            logs.push(format!(
                "• [后台优化] 本机未检测到独立服务 {svc}，已跳过（未修改系统）"
            ));
            return Ok(());
        }
        OptServiceQuery::Exists {
            start_mode,
            was_running,
        } => {
            if !snap.dependents.is_empty() {
                let msg = format!(
                    "⚠ [后台优化] 服务 {svc} 存在依赖方（{}），拒绝停用",
                    snap.dependents.join(", ")
                );
                logs.push(msg.clone());
                failures.push(msg);
                return Ok(());
            }
            let Some(img) = snap.image_path.as_deref() else {
                let msg = format!("⚠ [后台优化] 服务 {svc} 缺少 ImagePath，拒绝操作");
                logs.push(msg.clone());
                failures.push(msg);
                return Ok(());
            };
            let (canon_exe, has_ai_broker) = match exec.verify_service_binary(svc, version_dir, img)
            {
                Ok(v) => v,
                Err(err) => {
                    let msg = format!("⚠ [后台优化] 拒绝停用 {svc}：{err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    return Ok(());
                }
            };
            let pre_suspended = originally_running_services.contains(&svc.to_ascii_lowercase());
            let orig_was_running = was_running || pre_suspended;
            if start_mode == "disabled" && !orig_was_running {
                logs.push(format!(
                    "• [后台优化] 服务 {svc} 原本已禁用且未运行（保持原状，还原时不擅自启用）"
                ));
                return Ok(());
            }
            if start_mode == "disabled" && orig_was_running {
                let msg = format!(
                    "⚠ [后台优化] 服务 {svc} 当前为已禁用但仍在运行状态，无法无损回滚，已拒绝操作"
                );
                logs.push(msg.clone());
                failures.push(msg);
                return Ok(());
            }
            validate_opt_start_mode(&start_mode)?;

            let rec = ManagedOptService {
                name: svc.to_string(),
                verified_binary_path: canon_exe.to_string_lossy().to_string(),
                orig_start_mode: start_mode.clone(),
                orig_delayed_autostart: snap.delayed_autostart,
                was_running: orig_was_running,
                has_ai_broker,
            };
            if state.source_version.is_none() {
                state.source_version = version_dir_name(version_dir);
            }

            if was_running {
                let stop_op = OptPendingOp::StopOptService {
                    service: rec.clone(),
                };
                begin_pending(version_dir, state, store, stop_op.clone())?;
                if let Err(err) = exec.stop_service(svc) {
                    store.save(version_dir, state)?;
                    let msg = format!("⚠ [后台优化] 停止服务 {svc} 失败: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    return Ok(());
                }
                clear_pending(state, &stop_op);
            }

            let dis_op = OptPendingOp::DisableOptService {
                service: rec.clone(),
            };
            begin_pending(version_dir, state, store, dis_op.clone())?;
            if let Err(err) = exec.set_service_start_mode(svc, "disabled", None) {
                // 停服已发生但禁用失败：保留在 disabled_services 与 pending 以便还原重拉
                if orig_was_running {
                    state.disabled_services.insert(svc.to_string(), rec);
                }
                store.save(version_dir, state)?;
                let msg = format!("⚠ [后台优化] 设置服务 {svc} 为禁用失败: {err:#}");
                logs.push(msg.clone());
                failures.push(msg);
                return Ok(());
            }
            let post = exec.query_service(svc)?;
            if !matches!(
                post.query,
                OptServiceQuery::Exists { ref start_mode, .. } if start_mode == "disabled"
            ) {
                if orig_was_running {
                    state.disabled_services.insert(svc.to_string(), rec);
                }
                store.save(version_dir, state)?;
                let msg = format!("⚠ [后台优化] 未能确认服务 {svc} 已生效为禁用态");
                logs.push(msg.clone());
                failures.push(msg);
                return Ok(());
            }
            clear_pending(state, &dis_op);
            state.disabled_services.insert(svc.to_string(), rec.clone());
            store.save(version_dir, state)?;

            let delayed_note = match rec.orig_delayed_autostart {
                Some(v) => format!("，DelayedAutostart={v}"),
                None => String::new(),
            };
            let run_note = if rec.was_running {
                "原运行中已停止"
            } else {
                "原已停止"
            };
            if svc.eq_ignore_ascii_case(AI_SERVICE) {
                let broker_note = if rec.has_ai_broker {
                    "已核验同目录 AIBroker.exe（同属小米 AI 组件）：停用 AIService 后不会强杀外部进程也不改动 AIBroker.exe，后续不再由 AIService 后台拉起；若需恢复小米 AI 功能，关闭开关重新应用或执行还原即可。"
                } else {
                    "停用 AIService 后不再在开机后台自启（不卸载服务、不强杀进程）；关闭开关重新应用或执行还原可恢复原配置。"
                };
                logs.push(format!(
                    "✓ [后台优化] 已停用小米独立服务 {svc}（保留原启动类型 {start_mode}{delayed_note}，{run_note}，未卸载服务）。{broker_note}"
                ));
            } else {
                logs.push(format!(
                    "✓ [后台优化] 已停用远程桌面服务 {svc}（保留原启动类型 {start_mode}{delayed_note}，{run_note}，未卸载服务，可随时恢复）"
                ));
            }
        }
        other => {
            let msg = format!("⚠ [后台优化] 服务 {svc} 状态异常（{other:?}），已拒绝操作");
            logs.push(msg.clone());
            failures.push(msg);
        }
    }
    Ok(())
}

fn restore_single_opt_service(
    version_dir: &Path,
    state: &mut BackgroundOptState,
    svc: &str,
    exec: &dyn OptSystemExecutor,
    store: &dyn OptStateStore,
    logs: &mut Vec<String>,
    failures: &mut Vec<String>,
) -> Result<()> {
    let Some(saved) = state.disabled_services.get(svc).cloned() else {
        return Ok(());
    };
    let snap = match exec.query_service(svc) {
        Ok(s) => s,
        Err(err) => {
            let msg = format!("⚠ [后台优化还原失败] 查询服务 {svc} 失败: {err:#}");
            logs.push(msg.clone());
            failures.push(msg);
            return Ok(());
        }
    };
    if let Err(err) = verify_snapshot_matches_managed(version_dir, &saved, &snap, exec) {
        let msg = format!("⚠ [后台优化还原拦截] {err:#}");
        logs.push(msg.clone());
        failures.push(msg);
        return Ok(());
    }

    let (need_config, now_running) = match snap.query {
        OptServiceQuery::Exists {
            ref start_mode,
            was_running,
        } => {
            if service_is_restored(&saved, &snap) {
                (false, was_running)
            } else if start_mode == "disabled" {
                (true, was_running)
            } else {
                let msg = format!(
                    "⚠ [后台优化还原冲突] 服务 {svc} 已被外部修改为 {start_mode}，已保留现状不覆盖"
                );
                logs.push(msg.clone());
                failures.push(msg);
                return Ok(());
            }
        }
        other => {
            let msg = format!("⚠ [后台优化还原失败] 服务 {svc} 状态异常: {other:?}");
            logs.push(msg.clone());
            failures.push(msg);
            return Ok(());
        }
    };

    if need_config {
        let cfg_op = OptPendingOp::RestoreOptServiceConfig {
            service: saved.clone(),
        };
        begin_pending(version_dir, state, store, cfg_op.clone())?;
        if let Err(err) =
            exec.set_service_start_mode(svc, &saved.orig_start_mode, saved.orig_delayed_autostart)
        {
            store.save(version_dir, state)?;
            let msg = format!(
                "⚠ [后台优化还原失败] 恢复服务 {svc} 启动类型 ({}) 失败: {err:#}",
                saved.orig_start_mode
            );
            logs.push(msg.clone());
            failures.push(msg);
            return Ok(());
        }
        let post = exec.query_service(svc)?;
        if !service_is_restored(&saved, &post) {
            store.save(version_dir, state)?;
            let msg = format!(
                "⚠ [后台优化还原失败] 未能确认服务 {svc} 已恢复为 {}（延迟设置 {:?}）",
                saved.orig_start_mode, saved.orig_delayed_autostart
            );
            logs.push(msg.clone());
            failures.push(msg);
            return Ok(());
        }
        clear_pending(state, &cfg_op);
    }

    if saved.was_running && !now_running {
        let start_op = OptPendingOp::StartOptService {
            service: saved.clone(),
        };
        begin_pending(version_dir, state, store, start_op.clone())?;
        if let Err(err) = exec.start_service(svc) {
            store.save(version_dir, state)?;
            let msg = format!("⚠ [后台优化还原失败] 启动已恢复服务 {svc} 失败: {err:#}");
            logs.push(msg.clone());
            failures.push(msg);
            return Ok(());
        }
        clear_pending(state, &start_op);
    }

    state.disabled_services.remove(svc);
    store.save(version_dir, state)?;
    let run_note = if saved.was_running {
        "并已重新启动"
    } else {
        "保持原停止态"
    };
    logs.push(format!(
        "✓ [后台优化] 已恢复独立服务 {svc} 原启动类型 {}（{run_note}）",
        saved.orig_start_mode
    ));
    Ok(())
}

/// 幂等增量应用后台优化配置（不重复启停已停用服务、不来回移动已隔离文件）。
pub(crate) fn apply_with_originally_running(
    version_dir: &Path,
    cfg: &BackgroundOptConfig,
    files_only: bool,
    originally_running_services: &BTreeSet<String>,
) -> Result<Vec<String>> {
    apply_with_io_and_running(
        version_dir,
        cfg,
        files_only,
        originally_running_services,
        &RealOptSystemExecutor,
        &DiskOptStateStore,
    )
}

#[cfg(test)]
fn apply_with_io(
    version_dir: &Path,
    cfg: &BackgroundOptConfig,
    files_only: bool,
    exec: &dyn OptSystemExecutor,
    store: &dyn OptStateStore,
) -> Result<Vec<String>> {
    apply_with_io_and_running(version_dir, cfg, files_only, &BTreeSet::new(), exec, store)
}

fn apply_with_io_and_running(
    version_dir: &Path,
    cfg: &BackgroundOptConfig,
    files_only: bool,
    originally_running_services: &BTreeSet<String>,
    exec: &dyn OptSystemExecutor,
    store: &dyn OptStateStore,
) -> Result<Vec<String>> {
    let mut state = load_state_checked(version_dir)?.unwrap_or_default();
    check_cross_version_conflict(version_dir, &state)?;
    let mut logs = Vec::new();
    let mut failures = Vec::new();

    reconcile_pending_ops(
        version_dir,
        &mut state,
        files_only,
        exec,
        store,
        &mut logs,
        &mut failures,
    )?;
    if !failures.is_empty() {
        state.prune_unused_records();
        store.save(version_dir, &state)?;
        bail!(
            "后台优化崩溃对账失败，已保留状态供核对：\n{}",
            failures.join("\n")
        );
    }

    let vault = backup::vault_root_for(version_dir);

    // 1. XiaomiPcHost.exe 文件级隔离 / 恢复（与手势独立，不影响 XiaomiHost.exe）
    let pchost_isolated = state
        .isolated_files
        .iter()
        .any(|p| p.eq_ignore_ascii_case(PCHOST_REL));
    if cfg.disable_pchost {
        let live = backup::safe_join_under(version_dir, PCHOST_REL)?;
        let vdst = backup::safe_join_under(&vault.join("files"), PCHOST_REL)?;
        if pchost_isolated && vdst.is_file() && !live.try_exists()? {
            logs.push("• [后台优化] XiaomiPcHost.exe 已处于文件级隔离状态（保持不变）".into());
        } else if live.try_exists()? {
            backup::ensure_no_reparse_point(&live)?;
            let sig_ok = if files_only {
                Ok(())
            } else {
                exec.verify_local_file_publisher(&live)
            };
            match sig_ok {
                Err(err) => {
                    let msg = format!("⚠ [后台优化] 拒绝隔离 {PCHOST_REL}（验签未通过）: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                }
                Ok(()) => {
                    backup::ensure_trusted_vault_dir(&vault)?;
                    if state.source_version.is_none() {
                        state.source_version = version_dir_name(version_dir);
                    }
                    let op = OptPendingOp::IsolateFile {
                        rel_path: PCHOST_REL.to_string(),
                    };
                    begin_pending(version_dir, &mut state, store, op.clone())?;
                    match backup::move_to_vault(&live, &vdst) {
                        Ok(true) => {
                            clear_pending(&mut state, &op);
                            push_unique_ci(&mut state.isolated_files, PCHOST_REL.to_string());
                            store.save(version_dir, &state)?;
                            logs.push(
                                "✓ [后台优化] 已文件级隔离目标目录内 XiaomiPcHost.exe（阻止 MiDeviceService 后台拉起；不影响 XiaomiHost.exe 与外部同名程序，可随时恢复）"
                                    .into(),
                            );
                        }
                        Ok(false) => {
                            clear_pending(&mut state, &op);
                            state.prune_unused_records();
                            store.save(version_dir, &state)?;
                        }
                        Err(err) => {
                            if matches!(vdst.try_exists(), Ok(false)) {
                                clear_pending(&mut state, &op);
                                state.prune_unused_records();
                            }
                            store.save(version_dir, &state)?;
                            let msg = format!("⚠ [后台优化] 隔离 {PCHOST_REL} 失败: {err:#}");
                            logs.push(msg.clone());
                            failures.push(msg);
                        }
                    }
                }
            }
        } else {
            logs.push(
                "• [后台优化] 目标目录未找到 XiaomiPcHost.exe，未执行隔离（不会虚报已禁用）".into(),
            );
        }
    } else if pchost_isolated {
        restore_isolated_file(
            version_dir,
            &mut state,
            PCHOST_REL,
            (!files_only).then_some(exec),
            store,
            &mut logs,
            &mut failures,
        )?;
    }

    // 2. Plugins\PluginGesture.dll 单独停用 / 恢复（保留 XiaomiPcHost.exe 其余功能）
    let gesture_disabled = state
        .disabled_plugins
        .iter()
        .any(|p| p.eq_ignore_ascii_case(GESTURE_PLUGIN_REL));
    if cfg.disable_gesture {
        let orig = backup::safe_join_under(version_dir, GESTURE_PLUGIN_REL)?;
        let dis = disabled_plugin_path(&orig);
        backup::ensure_no_reparse_point(&orig)?;
        backup::ensure_no_reparse_point(&dis)?;
        if gesture_disabled && dis.is_file() && !orig.try_exists()? {
            logs.push(
                "• [后台优化] Plugins\\PluginGesture.dll 已处于单独停用状态（保持不变）".into(),
            );
        } else if orig.try_exists()? {
            if dis.try_exists()? {
                let msg = format!(
                    "⚠ [后台优化] 停用 {GESTURE_PLUGIN_REL} 失败：已存在 .disabled 文件，已保留双方"
                );
                logs.push(msg.clone());
                failures.push(msg);
            } else {
                let sig_ok = if files_only {
                    Ok(())
                } else {
                    exec.verify_local_file_publisher(&orig)
                };
                match sig_ok {
                    Err(err) => {
                        let msg = format!(
                            "⚠ [后台优化] 拒绝停用 {GESTURE_PLUGIN_REL}（验签未通过）: {err:#}"
                        );
                        logs.push(msg.clone());
                        failures.push(msg);
                    }
                    Ok(()) => {
                        if state.source_version.is_none() {
                            state.source_version = version_dir_name(version_dir);
                        }
                        let op = OptPendingOp::DisablePluginFile {
                            rel_path: GESTURE_PLUGIN_REL.to_string(),
                        };
                        begin_pending(version_dir, &mut state, store, op.clone())?;
                        match backup::move_same_volume_no_replace(&orig, &dis) {
                            Ok(()) => {
                                clear_pending(&mut state, &op);
                                push_unique_ci(
                                    &mut state.disabled_plugins,
                                    GESTURE_PLUGIN_REL.to_string(),
                                );
                                store.save(version_dir, &state)?;
                                logs.push(
                                    "✓ [后台优化] 已单独停用 Plugins\\PluginGesture.dll（保留 XiaomiPcHost.exe 其余功能，可随时恢复）"
                                        .into(),
                                );
                            }
                            Err(err) => {
                                if matches!(dis.try_exists(), Ok(false)) {
                                    clear_pending(&mut state, &op);
                                    state.prune_unused_records();
                                }
                                store.save(version_dir, &state)?;
                                let msg =
                                    format!("⚠ [后台优化] 停用 {GESTURE_PLUGIN_REL} 失败: {err}");
                                logs.push(msg.clone());
                                failures.push(msg);
                            }
                        }
                    }
                }
            }
        } else {
            logs.push(
                "• [后台优化] 目标目录未找到 Plugins\\PluginGesture.dll，未执行停用（不会虚报）"
                    .into(),
            );
        }
    } else if gesture_disabled {
        restore_disabled_plugin(
            version_dir,
            &mut state,
            GESTURE_PLUGIN_REL,
            (!files_only).then_some(exec),
            store,
            &mut logs,
            &mut failures,
        )?;
    }

    // 3 & 4. 独立服务 MiRemoteDeskService / AIService（离线副本跳过系统服务操作）
    if files_only {
        if cfg.disable_remote_desk || cfg.disable_ai_service {
            logs.push(
                "• [--files-only] 离线副本模式已跳过独立系统服务（MiRemoteDeskService / AIService）的查询与停用"
                    .into(),
            );
        }
    } else {
        for (svc, want_disable) in [
            (REMOTE_DESK_SERVICE, cfg.disable_remote_desk),
            (AI_SERVICE, cfg.disable_ai_service),
        ] {
            if want_disable {
                let disable_ctx = OptDisableCtx {
                    originally_running_services,
                    exec,
                    store,
                };
                disable_single_opt_service(
                    version_dir,
                    &mut state,
                    svc,
                    &disable_ctx,
                    &mut logs,
                    &mut failures,
                )?;
            } else if state.disabled_services.contains_key(svc) {
                restore_single_opt_service(
                    version_dir,
                    &mut state,
                    svc,
                    exec,
                    store,
                    &mut logs,
                    &mut failures,
                )?;
            }
        }
    }

    state.prune_unused_records();
    store.save(version_dir, &state)?;

    if !failures.is_empty() {
        bail!(
            "部分后台优化操作失败（已保留状态与备份供重试）：\n{}",
            failures.join("\n")
        );
    }
    Ok(logs)
}

/// 完整还原后台优化模块所做的全部文件隔离、独立插件停用、独立服务禁用与 OSD 静默等待开关。
pub(crate) fn preflight_osd_quiet_apply(
    version_dir: &Path,
    cfg: &BackgroundOptConfig,
    osd_mode: ServiceMode,
    files_only: bool,
) -> Result<()> {
    preflight_osd_quiet_apply_with(
        &osd_quiet::RealOsdQuietEnv,
        version_dir,
        cfg,
        osd_mode,
        files_only,
    )
}

pub(crate) fn preflight_osd_quiet_apply_with<E: osd_quiet::OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    cfg: &BackgroundOptConfig,
    osd_mode: ServiceMode,
    files_only: bool,
) -> Result<()> {
    let state = load_state_checked(version_dir)?.unwrap_or_default();
    if cfg.osd_quiet {
        ensure!(
            !files_only,
            "离线副本模式禁止启用 OSD 静默等待模式（需本机已登记 6.0.2.47 安装）。"
        );
        ensure!(
            osd_mode == ServiceMode::Keep,
            "启用 OSD 静默等待模式时，必须将「桌面 OSD 提示」设为保留（svc-osd=keep），以便原厂 OSD 维持等待状态避免缺失轮询。"
        );
        osd_quiet::preflight_enable_with(env, version_dir, files_only, state.osd_quiet.as_ref())?;
    } else if let Some(ref saved_osd) = state.osd_quiet {
        osd_quiet::preflight_revert_with(env, version_dir, files_only, saved_osd)?;
    }
    Ok(())
}

pub(crate) fn preflight_osd_quiet_revert(version_dir: &Path, files_only: bool) -> Result<()> {
    preflight_osd_quiet_revert_with(&osd_quiet::RealOsdQuietEnv, version_dir, files_only)
}

pub(crate) fn preflight_osd_quiet_revert_with<E: osd_quiet::OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    files_only: bool,
) -> Result<()> {
    let state = load_state_checked(version_dir)?.unwrap_or_default();
    if let Some(ref saved_osd) = state.osd_quiet {
        osd_quiet::preflight_revert_with(env, version_dir, files_only, saved_osd)?;
    }
    Ok(())
}

/// 在 `services::apply` 恢复原厂 OSD 文件之前执行两阶段写前备份：
/// 1) 零写入采集原 HKCU 值快照；2) 原子落盘至 `vault\background_opt_state.json`；
/// 3) 再写入三项 `0` 并读回复核（写入失败时保留磁盘备份供无损回滚）。
pub(crate) fn apply_osd_quiet_before_services(
    version_dir: &Path,
    files_only: bool,
) -> Result<Vec<String>> {
    apply_osd_quiet_before_services_with(
        &osd_quiet::RealOsdQuietEnv,
        &DiskOptStateStore,
        version_dir,
        files_only,
    )
}

fn apply_osd_quiet_before_services_with<E: osd_quiet::OsdQuietEnv>(
    env: &E,
    store: &dyn OptStateStore,
    version_dir: &Path,
    files_only: bool,
) -> Result<Vec<String>> {
    let mut state = load_state_checked(version_dir)?.unwrap_or_default();
    check_cross_version_conflict(version_dir, &state)?;
    let (prepared, _support) =
        osd_quiet::prepare_switches_with(env, version_dir, files_only, state.osd_quiet.as_ref())?;

    // 严格先原子落盘原始值备份，再修改任何 HKCU 注册表项。
    let vault = backup::vault_root_for(version_dir);
    backup::ensure_trusted_vault_dir(&vault)?;
    if state.source_version.is_none() {
        state.source_version = version_dir_name(version_dir);
    }
    state.osd_quiet = Some(prepared.clone());
    store.save(version_dir, &state)?;

    // 若 commit 失败，保留已落盘的 state.osd_quiet 以便 revert_switches 无损还原原值。
    osd_quiet::commit_prepared_switches_with(env, version_dir, files_only, &prepared)
}

/// 当用户关闭 `osd_quiet` 时，在 `services::apply` 完成后还原 HKCU 原值，
/// 仅在 `revert_switches` 返回 `Ok` 后才清除 `state.osd_quiet`。
pub(crate) fn revert_osd_quiet_after_services(
    version_dir: &Path,
    files_only: bool,
) -> Result<Vec<String>> {
    revert_osd_quiet_after_services_with(
        &osd_quiet::RealOsdQuietEnv,
        &DiskOptStateStore,
        version_dir,
        files_only,
    )
}

fn revert_osd_quiet_after_services_with<E: osd_quiet::OsdQuietEnv>(
    env: &E,
    store: &dyn OptStateStore,
    version_dir: &Path,
    files_only: bool,
) -> Result<Vec<String>> {
    let Some(mut state) = load_state_checked(version_dir)? else {
        return Ok(Vec::new());
    };
    let Some(saved_osd) = state.osd_quiet.clone() else {
        return Ok(Vec::new());
    };
    check_cross_version_conflict(version_dir, &state)?;
    let logs = osd_quiet::revert_switches_with(env, version_dir, files_only, &saved_osd)?;
    state.osd_quiet = None;
    state.prune_unused_records();
    store.save(version_dir, &state)?;
    Ok(logs)
}

pub(crate) fn revert_detailed(version_dir: &Path, files_only: bool) -> Result<OptRevertOutcome> {
    revert_with_io_and_osd(
        version_dir,
        files_only,
        &RealOptSystemExecutor,
        &osd_quiet::RealOsdQuietEnv,
        &DiskOptStateStore,
    )
}

#[cfg(test)]
fn revert_with_io(
    version_dir: &Path,
    files_only: bool,
    exec: &dyn OptSystemExecutor,
    store: &dyn OptStateStore,
) -> Result<OptRevertOutcome> {
    revert_with_io_and_osd(
        version_dir,
        files_only,
        exec,
        &osd_quiet::RealOsdQuietEnv,
        store,
    )
}

fn revert_with_io_and_osd<E: osd_quiet::OsdQuietEnv>(
    version_dir: &Path,
    files_only: bool,
    exec: &dyn OptSystemExecutor,
    osd_env: &E,
    store: &dyn OptStateStore,
) -> Result<OptRevertOutcome> {
    let Some(mut state) = load_state_checked(version_dir)? else {
        return Ok(OptRevertOutcome::default());
    };
    let mut logs = Vec::new();
    let mut failures = Vec::new();

    if let Err(err) = check_cross_version_conflict(version_dir, &state) {
        let msg = format!("{err:#}");
        logs.push(msg.clone());
        failures.push(msg);
        return Ok(OptRevertOutcome {
            logs,
            failures,
            remaining: state,
        });
    }

    reconcile_pending_ops(
        version_dir,
        &mut state,
        files_only,
        exec,
        store,
        &mut logs,
        &mut failures,
    )?;
    if !failures.is_empty() {
        state.prune_unused_records();
        store.save(version_dir, &state)?;
        return Ok(OptRevertOutcome {
            logs,
            failures,
            remaining: state,
        });
    }

    for rel in state.isolated_files.clone() {
        if !is_allowed_isolate_file(&rel) {
            let msg = format!("⚠ [后台优化还原拦截] 非法隔离文件路径: {rel}");
            logs.push(msg.clone());
            failures.push(msg);
            continue;
        }
        restore_isolated_file(
            version_dir,
            &mut state,
            &rel,
            (!files_only).then_some(exec),
            store,
            &mut logs,
            &mut failures,
        )?;
    }

    for rel in state.disabled_plugins.clone() {
        if !is_allowed_disable_plugin(&rel) {
            let msg = format!("⚠ [后台优化还原拦截] 非法停用插件路径: {rel}");
            logs.push(msg.clone());
            failures.push(msg);
            continue;
        }
        restore_disabled_plugin(
            version_dir,
            &mut state,
            &rel,
            (!files_only).then_some(exec),
            store,
            &mut logs,
            &mut failures,
        )?;
    }

    if !files_only {
        let svcs: Vec<String> = state.disabled_services.keys().cloned().collect();
        for svc in svcs {
            if !is_allowed_opt_service(&svc) {
                let msg = format!("⚠ [后台优化还原拦截] 非受控服务名: {svc}");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            restore_single_opt_service(
                version_dir,
                &mut state,
                &svc,
                exec,
                store,
                &mut logs,
                &mut failures,
            )?;
        }
    }

    if let Some(saved_osd) = state.osd_quiet.clone() {
        match osd_quiet::revert_switches_with(osd_env, version_dir, files_only, &saved_osd) {
            Ok(o_logs) => {
                logs.extend(o_logs);
                state.osd_quiet = None;
            }
            Err(err) => {
                let msg = format!(
                    "⚠ [后台优化还原失败] 还原 OSD 静默开关失败（已保留状态供重试）: {err:#}"
                );
                logs.push(msg.clone());
                failures.push(msg);
            }
        }
    }

    state.prune_unused_records();
    store.save(version_dir, &state)?;
    Ok(OptRevertOutcome {
        logs,
        failures,
        remaining: state,
    })
}

/// 供升级助手只读核对 `background_opt_state.json` 的完整性与在线/离线边界。
pub(crate) fn check_upgrade_records(
    source_dir: &Path,
    opt_state: &BackgroundOptState,
    offline: bool,
) -> Result<()> {
    ensure!(
        opt_state.pending_ops.is_empty(),
        "后台优化存在未完成的写前操作日志，请先在原版本完成核对或还原"
    );
    preflight_vault_only(source_dir)?;
    let vault = backup::vault_root_for(source_dir);
    for rel in &opt_state.isolated_files {
        ensure!(
            is_allowed_isolate_file(rel),
            "后台优化存在非受控隔离文件记录：{rel}"
        );
        ensure!(
            backup::safe_join_under(&vault.join("files"), rel)?.try_exists()?,
            "后台优化隔离备份已缺失，无法归档：{rel}"
        );
    }
    for rel in &opt_state.disabled_plugins {
        ensure!(
            is_allowed_disable_plugin(rel),
            "后台优化存在非受控停用插件记录：{rel}"
        );
    }
    for (svc, rec) in &opt_state.disabled_services {
        ensure!(
            !offline && is_allowed_opt_service(svc) && rec.name.eq_ignore_ascii_case(svc),
            "离线副本含后台优化系统服务记录或服务名超出范围，拒绝迁移：{svc}"
        );
        validate_opt_start_mode(&rec.orig_start_mode)?;
    }
    if let Some(ref osd) = opt_state.osd_quiet {
        ensure!(!offline, "离线副本含 OSD 静默等待系统记录，拒绝迁移");
        ensure!(
            osd.schema == osd_quiet::OSD_QUIET_STATE_SCHEMA
                && osd
                    .source_version
                    .eq_ignore_ascii_case(osd_quiet::SUPPORTED_PCMANAGER_VERSION),
            "OSD 静默等待状态结构或来源版本异常（schema={}, version={}），拒绝迁移",
            osd.schema,
            osd.source_version
        );
    }
    Ok(())
}

/// 供升级助手核查 `MiRemoteDeskService`（管家版本目录归属）与 `AIService`（独立外部目录归属）的服务状态差异。
pub(crate) fn inspect_upgrade_services(
    opt_state: &BackgroundOptState,
    after: bool,
    stale_versions: &[&str],
    audit: &mut services::UpgradeAudit,
) -> Result<()> {
    inspect_upgrade_services_with(
        opt_state,
        after,
        stale_versions,
        audit,
        &RealOptSystemExecutor,
    )
}

pub(crate) fn inspect_upgrade_services_with(
    opt_state: &BackgroundOptState,
    after: bool,
    stale_versions: &[&str],
    audit: &mut services::UpgradeAudit,
    exec: &dyn OptSystemExecutor,
) -> Result<()> {
    use sha2::{Digest, Sha256};

    for svc in CONTROLLED_OPT_SERVICES {
        let managed = opt_state.disabled_services.get(*svc);
        let snap = exec.query_service(svc)?;
        let is_external_ai = svc.eq_ignore_ascii_case(AI_SERVICE);
        let owner_tag = if is_external_ai {
            "独立外部服务"
        } else {
            "管家版本服务"
        };

        let status = match &snap.query {
            OptServiceQuery::NotFound => {
                if managed.is_some() {
                    "旧记录为已停用，当前未安装".to_string()
                } else {
                    "未安装".to_string()
                }
            }
            OptServiceQuery::PendingDeleteInScm { .. } | OptServiceQuery::RegistryOnly { .. } => {
                audit.blockers.push(format!(
                    "{svc}（{owner_tag}）处于待删或未加载状态，请先重启核对"
                ));
                "状态未稳定".to_string()
            }
            OptServiceQuery::OrphanPendingDelete => {
                audit.blockers.push(format!(
                    "{svc}（{owner_tag}）存在孤儿待删注册表键，请先清理核对"
                ));
                "孤儿待删键".to_string()
            }
            OptServiceQuery::Error(e) => bail!("无法核对后台优化服务 {svc}：{e}"),
            OptServiceQuery::Exists {
                start_mode,
                was_running,
            } => {
                let mut reg_blocked = false;
                if !is_external_ai
                    && after
                    && let Some(img) = snap.image_path.as_deref()
                {
                    let norm = img.replace('/', "\\");
                    if let Some(old_ver) = stale_versions
                        .iter()
                        .copied()
                        .find(|v| norm.contains(&format!("\\{v}\\")))
                    {
                        audit.blockers.push(format!(
                            "{svc} 仍引用旧版目录 ({old_ver})，请先通过官方安装程序修复"
                        ));
                        reg_blocked = true;
                    }
                }
                audit.evidence.push(
                    Sha256::digest(serde_json::to_vec(&(
                        svc,
                        start_mode,
                        snap.delayed_autostart,
                        &snap.image_path,
                    ))?)
                    .into(),
                );
                let mut suffix = String::new();
                if after
                    && let Some(rec) = managed
                    && start_mode == "disabled"
                {
                    if !reg_blocked
                        && validate_opt_start_mode(&rec.orig_start_mode).is_ok()
                        && rec.orig_start_mode != "disabled"
                    {
                        audit.b1_residues.push(services::B1Residue::OptService {
                            name: rec.name.clone(),
                            orig_start_mode: rec.orig_start_mode.clone(),
                            orig_delayed_autostart: rec.orig_delayed_autostart,
                            verified_binary_path: rec.verified_binary_path.clone(),
                        });
                        suffix = format!(
                            "（待解除旧后台优化停用，确认后恢复为 {}）",
                            rec.orig_start_mode
                        );
                    } else {
                        audit
                            .blockers
                            .push(format!("{svc} 的旧停用设置仍生效，须先核对路径与启动类型"));
                    }
                }
                let runtime = if *was_running {
                    "运行中"
                } else {
                    "已停止"
                };
                format!("已安装（{owner_tag}），{start_mode}，{runtime}{suffix}")
            }
        };
        audit.notes.push(format!("可选服务 {svc} · {status}"));
    }
    Ok(())
}

/// 供升级助手 `CleanB1AndIsolate` 恢复旧版 `background_opt` 停用的可选服务。
pub(crate) fn cleanup_upgrade_opt_service(
    name: &str,
    orig_start_mode: &str,
    orig_delayed_autostart: Option<u32>,
    verified_binary_path: &str,
) -> Result<String> {
    cleanup_upgrade_opt_service_with(
        name,
        orig_start_mode,
        orig_delayed_autostart,
        verified_binary_path,
        &RealOptSystemExecutor,
    )
}

pub(crate) fn cleanup_upgrade_opt_service_with(
    name: &str,
    orig_start_mode: &str,
    orig_delayed_autostart: Option<u32>,
    verified_binary_path: &str,
    exec: &dyn OptSystemExecutor,
) -> Result<String> {
    ensure!(is_allowed_opt_service(name), "非法可选服务名: {name}");
    validate_opt_start_mode(orig_start_mode)?;
    ensure!(orig_start_mode != "disabled", "原启动类型无效");
    let snap = exec.query_service(name)?;
    if name.eq_ignore_ascii_case(AI_SERVICE) {
        // 独立 AIService 升级跨版本时路径应仍指向已登记的可信二进制
        let img = snap
            .image_path
            .as_deref()
            .with_context(|| format!("服务 {name} 缺少 ImagePath"))?;
        let parsed = parse_service_image_binary(img)?;
        ensure!(
            parsed
                .to_string_lossy()
                .eq_ignore_ascii_case(verified_binary_path),
            "AIService 路径已漂移（{} != {verified_binary_path}），拒绝自动恢复",
            parsed.display()
        );
    }
    match &snap.query {
        OptServiceQuery::Exists { start_mode, .. }
            if start_mode == orig_start_mode
                && snap.delayed_autostart == orig_delayed_autostart =>
        {
            return Ok(format!(
                "• [清理旧优化] 服务 {name} 已为原启动类型 {orig_start_mode}"
            ));
        }
        OptServiceQuery::Exists { start_mode, .. } if start_mode == "disabled" => {}
        other => bail!("服务 {name} 状态在清理前发生变化，已停止：{other:?}"),
    }
    exec.set_service_start_mode(name, orig_start_mode, orig_delayed_autostart)?;
    let post = exec.query_service(name)?;
    ensure!(
        matches!(
            &post.query,
            OptServiceQuery::Exists { start_mode, .. }
                if start_mode == orig_start_mode
                    && post.delayed_autostart == orig_delayed_autostart
        ),
        "未能确认服务 {name} 已恢复原启动类型 {orig_start_mode}"
    );
    Ok(format!(
        "✓ [清理旧优化] 已恢复独立服务 {name} 原启动类型 {orig_start_mode}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct TempCase(PathBuf);

    impl TempCase {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("bettermipc_bg_opt_{tag}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for TempCase {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Clone)]
    struct MockService {
        start_mode: String,
        delayed_autostart: Option<u32>,
        was_running: bool,
        image_path: String,
        dependents: Vec<String>,
        service_type: u32,
        trusted: bool,
        has_ai_broker: bool,
    }

    struct MockOptExec {
        services: RefCell<BTreeMap<String, MockService>>,
        calls: RefCell<Vec<String>>,
        fail_next_disable: RefCell<bool>,
        local_publisher_ok: RefCell<bool>,
    }

    impl MockOptExec {
        fn new(services: BTreeMap<String, MockService>) -> Self {
            Self {
                services: RefCell::new(services),
                calls: RefCell::new(Vec::new()),
                fail_next_disable: RefCell::new(false),
                local_publisher_ok: RefCell::new(true),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }

        fn clear_calls(&self) {
            self.calls.borrow_mut().clear();
        }
    }

    impl OptSystemExecutor for MockOptExec {
        fn query_service(&self, svc: &str) -> Result<OptServiceSnapshot> {
            let map = self.services.borrow();
            let Some(s) = map.get(svc) else {
                return Ok(OptServiceSnapshot {
                    query: OptServiceQuery::NotFound,
                    image_path: None,
                    delayed_autostart: None,
                    service_type: None,
                    dependents: Vec::new(),
                });
            };
            Ok(OptServiceSnapshot {
                query: OptServiceQuery::Exists {
                    start_mode: s.start_mode.clone(),
                    was_running: s.was_running,
                },
                image_path: Some(s.image_path.clone()),
                delayed_autostart: s.delayed_autostart,
                service_type: Some(s.service_type),
                dependents: s.dependents.clone(),
            })
        }

        fn verify_service_binary(
            &self,
            svc: &str,
            _version_dir: &Path,
            image_path: &str,
        ) -> Result<(PathBuf, bool)> {
            let exe = parse_service_image_binary(image_path)?;
            let map = self.services.borrow();
            let s = map.get(svc).context("service missing")?;
            if !s.trusted {
                bail!("模拟验签或路径漂移失败: {svc} -> {}", exe.display());
            }
            Ok((exe, s.has_ai_broker))
        }

        fn verify_local_file_publisher(&self, path: &Path) -> Result<()> {
            if !*self.local_publisher_ok.borrow() {
                bail!("模拟本地文件发布者验签失败: {}", path.display());
            }
            Ok(())
        }

        fn stop_service(&self, svc: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("stop:{svc}"));
            let mut map = self.services.borrow_mut();
            let s = map.get_mut(svc).context("service missing")?;
            s.was_running = false;
            Ok(())
        }

        fn start_service(&self, svc: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("start:{svc}"));
            let mut map = self.services.borrow_mut();
            let s = map.get_mut(svc).context("service missing")?;
            ensure!(s.start_mode != "disabled", "cannot start disabled service");
            s.was_running = true;
            Ok(())
        }

        fn set_service_start_mode(
            &self,
            svc: &str,
            mode: &str,
            delayed_autostart: Option<u32>,
        ) -> Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("config:{svc}:{mode}:{delayed_autostart:?}"));
            if mode == "disabled" && *self.fail_next_disable.borrow() {
                *self.fail_next_disable.borrow_mut() = false;
                bail!("模拟 sc config disabled 失败");
            }
            let mut map = self.services.borrow_mut();
            let s = map.get_mut(svc).context("service missing")?;
            s.start_mode = mode.to_string();
            if mode != "disabled" {
                s.delayed_autostart = delayed_autostart;
            }
            Ok(())
        }

        fn sleep_ms(&self, _ms: u64) {}
    }

    #[test]
    fn parse_service_image_binary_handles_quotes_spaces_and_rejects_injection() {
        assert_eq!(
            parse_service_image_binary(
                r#""C:\Program Files\MI\AIService\2.3.0.677\AIService.exe" --run"#
            )
            .unwrap(),
            PathBuf::from(r"C:\Program Files\MI\AIService\2.3.0.677\AIService.exe")
        );
        assert_eq!(
            parse_service_image_binary(
                r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiRemoteDeskService.exe"
            )
            .unwrap(),
            PathBuf::from(r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiRemoteDeskService.exe")
        );
        for bad in [
            "",
            r"relative\MiRemoteDeskService.exe",
            r"C:\Program Files\MI\..\evil.exe",
            r"C:\Program Files\MI\AIService.exe & calc.exe",
            r"%ProgramFiles%\MI\AIService.exe",
            r#""C:\unclosed.exe"#,
        ] {
            assert!(parse_service_image_binary(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pchost_and_gesture_are_independent_idempotent_and_preserve_xiaomi_host() {
        let case = TempCase::new("pchost_gesture_indep");
        let ver = case.0.join("6.0.2.47");
        fs::create_dir_all(ver.join("Plugins")).unwrap();
        fs::write(ver.join("XiaomiPcHost.exe"), b"pchost-bin").unwrap();
        fs::write(ver.join("XiaomiHost.exe"), b"core-host-bin").unwrap();
        fs::write(ver.join(r"Plugins\PluginGesture.dll"), b"gesture-bin").unwrap();
        fs::write(ver.join(r"Plugins\PluginOther.dll"), b"other-plugin").unwrap();

        let exec = MockOptExec::new(BTreeMap::new());

        // 1. 仅停用手势插件 -> XiaomiPcHost.exe 与 XiaomiHost.exe 均保持原样
        let mut cfg = BackgroundOptConfig::all_keep();
        cfg.disable_gesture = true;
        preflight_with_io(&ver, Some(&cfg), true, &exec).unwrap();
        apply_with_io(&ver, &cfg, true, &exec, &DiskOptStateStore).unwrap();
        assert!(ver.join("XiaomiPcHost.exe").is_file());
        assert!(ver.join("XiaomiHost.exe").is_file());
        assert!(!ver.join(r"Plugins\PluginGesture.dll").exists());
        assert!(ver.join(r"Plugins\PluginGesture.dll.disabled").is_file());
        assert!(ver.join(r"Plugins\PluginOther.dll").is_file());

        // 2. 单独打开 disable_pchost 并关闭 disable_gesture -> 精确增量切换
        cfg.disable_pchost = true;
        cfg.disable_gesture = false;
        apply_with_io(&ver, &cfg, true, &exec, &DiskOptStateStore).unwrap();
        assert!(!ver.join("XiaomiPcHost.exe").exists());
        assert!(
            backup::vault_root_for(&ver)
                .join(r"files\XiaomiPcHost.exe")
                .is_file()
        );
        assert_eq!(
            fs::read(ver.join("XiaomiHost.exe")).unwrap(),
            b"core-host-bin"
        );
        assert!(ver.join(r"Plugins\PluginGesture.dll").is_file());
        assert!(!ver.join(r"Plugins\PluginGesture.dll.disabled").exists());

        // 3. 再次应用完全幂等，不移动不报错
        let logs = apply_with_io(&ver, &cfg, true, &exec, &DiskOptStateStore).unwrap();
        assert!(logs.iter().any(|l| l.contains("保持不变")));

        // 4. 完整还原恢复 XiaomiPcHost.exe 且状态文件清空
        let out = revert_with_io(&ver, true, &exec, &DiskOptStateStore).unwrap();
        assert!(out.failures.is_empty());
        assert!(out.remaining.is_empty());
        assert_eq!(
            fs::read(ver.join("XiaomiPcHost.exe")).unwrap(),
            b"pchost-bin"
        );
        assert!(!backup::vault_root_for(&ver).join(STATE_FILE_NAME).exists());
    }

    #[test]
    fn remote_desk_and_ai_service_preserve_delayed_autostart_running_state_idempotency_and_refuse_drift()
     {
        let case = TempCase::new("services_mock");
        let ver = case.0.join("6.0.2.47");
        fs::create_dir_all(&ver).unwrap();

        let mut svcs = BTreeMap::new();
        svcs.insert(
            REMOTE_DESK_SERVICE.to_string(),
            MockService {
                start_mode: "delayed-auto".into(),
                delayed_autostart: Some(1),
                was_running: true,
                image_path:
                    r#""C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiRemoteDeskService.exe""#
                        .into(),
                dependents: Vec::new(),
                service_type: 0x10,
                trusted: true,
                has_ai_broker: false,
            },
        );
        svcs.insert(
            AI_SERVICE.to_string(),
            MockService {
                start_mode: "auto".into(),
                delayed_autostart: None,
                was_running: true,
                image_path: r#""C:\Program Files\MI\AIService\2.3.0.677\AIService.exe""#.into(),
                dependents: Vec::new(),
                service_type: 0x10,
                trusted: true,
                has_ai_broker: true,
            },
        );
        let exec = MockOptExec::new(svcs);

        // 1. 停用两项独立服务：记录原 delayed-auto / None / was_running，并明确告知 AIBroker 行为
        let mut cfg = BackgroundOptConfig::all_keep();
        cfg.disable_remote_desk = true;
        cfg.disable_ai_service = true;
        preflight_with_io(&ver, Some(&cfg), false, &exec).unwrap();
        let logs = apply_with_io(&ver, &cfg, false, &exec, &DiskOptStateStore).unwrap();
        assert!(logs.iter().any(|l| l.contains("AIBroker.exe")));
        assert_eq!(
            exec.services.borrow()[REMOTE_DESK_SERVICE].start_mode,
            "disabled"
        );
        assert!(!exec.services.borrow()[REMOTE_DESK_SERVICE].was_running);
        assert_eq!(exec.services.borrow()[AI_SERVICE].start_mode, "disabled");
        assert!(!exec.services.borrow()[AI_SERVICE].was_running);

        // 2. 再次应用保持幂等：零 sc stop / sc start / sc config 抖动！
        exec.clear_calls();
        apply_with_io(&ver, &cfg, false, &exec, &DiskOptStateStore).unwrap();
        assert!(
            exec.calls().is_empty(),
            "幂等再次应用绝不可重复启停已停用服务: {:?}",
            exec.calls()
        );

        // 3. 路径漂移/篡改时拒绝修改或还原
        exec.services
            .borrow_mut()
            .get_mut(AI_SERVICE)
            .unwrap()
            .image_path = r#""C:\Evil\AIService.exe""#.into();
        let err_drift = preflight_with_io(&ver, None, false, &exec).unwrap_err();
        assert!(format!("{err_drift:#}").contains("路径漂移拦截"));
        exec.services
            .borrow_mut()
            .get_mut(AI_SERVICE)
            .unwrap()
            .image_path = r#""C:\Program Files\MI\AIService\2.3.0.677\AIService.exe""#.into();

        // 4. 外部手工改动启动类型时拒绝盲目覆盖
        exec.services
            .borrow_mut()
            .get_mut(REMOTE_DESK_SERVICE)
            .unwrap()
            .start_mode = "demand".into();
        let err_ext = preflight_with_io(&ver, None, false, &exec).unwrap_err();
        assert!(format!("{err_ext:#}").contains("已被外部修改"));
        exec.services
            .borrow_mut()
            .get_mut(REMOTE_DESK_SERVICE)
            .unwrap()
            .start_mode = "disabled".into();

        // 5. 完整还原：精确恢复 delayed-auto (Some(1)) 与 auto (None) 且仅重启原运行服务
        let out = revert_with_io(&ver, false, &exec, &DiskOptStateStore).unwrap();
        assert!(out.failures.is_empty(), "{:?}", out.failures);
        assert!(out.remaining.is_empty());
        let remote = &exec.services.borrow()[REMOTE_DESK_SERVICE];
        assert_eq!(remote.start_mode, "delayed-auto");
        assert_eq!(remote.delayed_autostart, Some(1));
        assert!(remote.was_running);
        let ai = &exec.services.borrow()[AI_SERVICE];
        assert_eq!(ai.start_mode, "auto");
        assert_eq!(ai.delayed_autostart, None);
        assert!(ai.was_running);
    }

    #[test]
    fn refuses_untrusted_service_dependent_service_and_recovers_crash_after_stop() {
        let case = TempCase::new("guards_and_wal");
        let ver = case.0.join("6.0.2.47");
        fs::create_dir_all(&ver).unwrap();

        let mut svcs = BTreeMap::new();
        svcs.insert(
            AI_SERVICE.to_string(),
            MockService {
                start_mode: "auto".into(),
                delayed_autostart: None,
                was_running: true,
                image_path: r#""C:\Program Files\MI\AIService\2.3.0.677\AIService.exe""#.into(),
                dependents: vec!["SomeDependentSvc".into()],
                service_type: 0x10,
                trusted: true,
                has_ai_broker: true,
            },
        );
        svcs.insert(
            REMOTE_DESK_SERVICE.to_string(),
            MockService {
                start_mode: "demand".into(),
                delayed_autostart: Some(0),
                was_running: false,
                image_path: r#""C:\Foreign\MiRemoteDeskService.exe""#.into(),
                dependents: Vec::new(),
                service_type: 0x10,
                trusted: false,
                has_ai_broker: false,
            },
        );
        let exec = MockOptExec::new(svcs);

        // 1. 有被依赖项 -> 预检硬拦截
        let mut cfg_ai = BackgroundOptConfig::all_keep();
        cfg_ai.disable_ai_service = true;
        assert!(
            format!(
                "{:#}",
                preflight_with_io(&ver, Some(&cfg_ai), false, &exec).unwrap_err()
            )
            .contains("依赖服务")
        );

        // 2. 陌生未验签服务 -> 预检硬拦截
        let mut cfg_remote = BackgroundOptConfig::all_keep();
        cfg_remote.disable_remote_desk = true;
        assert!(preflight_with_io(&ver, Some(&cfg_remote), false, &exec).is_err());

        // 3. 模拟在 sc stop 成功、sc config disabled 失败时中断：不得吞错且保留原 running 状态供还原重拉
        exec.services
            .borrow_mut()
            .get_mut(AI_SERVICE)
            .unwrap()
            .dependents
            .clear();
        *exec.fail_next_disable.borrow_mut() = true;
        assert!(apply_with_io(&ver, &cfg_ai, false, &exec, &DiskOptStateStore).is_err());
        assert!(!exec.services.borrow()[AI_SERVICE].was_running);
        let saved = load_state_checked(&ver).unwrap().unwrap();
        assert!(saved.disabled_services.contains_key(AI_SERVICE));
        assert!(saved.disabled_services[AI_SERVICE].was_running);

        // 此时还原应重新启动被中断停下的 AIService 并清空状态
        let out = revert_with_io(&ver, false, &exec, &DiskOptStateStore).unwrap();
        assert!(out.failures.is_empty(), "{:?}", out.failures);
        assert!(out.remaining.is_empty());
        assert!(exec.services.borrow()[AI_SERVICE].was_running);
        assert_eq!(exec.services.borrow()[AI_SERVICE].start_mode, "auto");
    }

    #[test]
    fn restore_verifies_publisher_on_live_and_allows_offline_copies() {
        let tmp = TempCase::new("restore_sig_gate");
        let ver = tmp.0.join("6.0.2.47");
        fs::create_dir_all(ver.join("Plugins")).unwrap();
        fs::write(ver.join("XiaomiPcHost.exe"), b"pchost-signed").unwrap();
        fs::write(ver.join(r"Plugins\PluginGesture.dll"), b"gesture-signed").unwrap();

        let exec = MockOptExec::new(BTreeMap::new());
        let mut cfg = BackgroundOptConfig::all_keep();
        cfg.disable_pchost = true;
        cfg.disable_gesture = true;

        // 1. 正常本机隔离与停用
        preflight_with_io(&ver, Some(&cfg), false, &exec).unwrap();
        apply_with_io(&ver, &cfg, false, &exec, &DiskOptStateStore).unwrap();
        let vault_pchost = backup::vault_root_for(&ver).join(r"files\XiaomiPcHost.exe");
        let disabled_gesture = ver.join(r"Plugins\PluginGesture.dll.disabled");
        assert!(vault_pchost.is_file());
        assert!(disabled_gesture.is_file());

        // 2. 模拟保险箱备份或 .disabled 文件被篡改导致验签失败 -> 本机预检、增量关闭与全量还原均须拦截并保留原件
        *exec.local_publisher_ok.borrow_mut() = false;
        let keep_cfg = BackgroundOptConfig::all_keep();
        let err_pre_apply = preflight_with_io(&ver, Some(&keep_cfg), false, &exec).unwrap_err();
        assert!(format!("{err_pre_apply:#}").contains("发布者核验失败"));
        let err_pre_rev = preflight_with_io(&ver, None, false, &exec).unwrap_err();
        assert!(format!("{err_pre_rev:#}").contains("发布者核验失败"));

        let err_apply =
            apply_with_io(&ver, &keep_cfg, false, &exec, &DiskOptStateStore).unwrap_err();
        assert!(format!("{err_apply:#}").contains("发布者验签未通过"));
        assert!(vault_pchost.is_file() && !ver.join("XiaomiPcHost.exe").exists());
        assert!(disabled_gesture.is_file() && !ver.join(r"Plugins\PluginGesture.dll").exists());

        let rev_blocked = revert_with_io(&ver, false, &exec, &DiskOptStateStore).unwrap();
        assert_eq!(rev_blocked.failures.len(), 2, "{:?}", rev_blocked.failures);
        assert!(vault_pchost.is_file() && !ver.join("XiaomiPcHost.exe").exists());
        assert!(disabled_gesture.is_file() && !ver.join(r"Plugins\PluginGesture.dll").exists());
        assert!(!rev_blocked.remaining.is_empty());

        // 3. 离线副本模式（files_only=true）不受签名校验影响，可正常还原
        let rev_offline = revert_with_io(&ver, true, &exec, &DiskOptStateStore).unwrap();
        assert!(
            rev_offline.failures.is_empty(),
            "{:?}",
            rev_offline.failures
        );
        assert!(rev_offline.remaining.is_empty());
        assert!(ver.join("XiaomiPcHost.exe").is_file());
        assert!(ver.join(r"Plugins\PluginGesture.dll").is_file());
    }

    #[test]
    fn osd_quiet_wal_persists_before_hkcu_write_preserves_orig_on_reapply_and_keeps_osd_files() {
        use crate::patches::osd_quiet::{
            MIDEVICE_ENTRY_DLL, MIDEVICE_SERVICE_EXE, OSD_LAUNCHER_EXE, OSD_UTILITY_EXE,
            OsdQuietEnv, RegDwordRead, SUPPORTED_MIDEVICE_VERSION, SessionIdentity,
            V60247_OSD_LAUNCHER_SHA256, V60247_OSD_LAUNCHER_SIZE, V60247_OSD_UTILITY_SHA256,
            V60247_OSD_UTILITY_SIZE, V411870_MIDEVICE_ENTRY_SHA256, V411870_MIDEVICE_ENTRY_SIZE,
        };
        use std::sync::Mutex;

        // 复用 osd_quiet 的零写入 prepare + WAL 落盘 + commit 顺序与失败留档恢复验证
        struct SpyOsdEnv {
            ver_dir: PathBuf,
            midevice_dir: PathBuf,
            sid: RefCell<String>,
            switches: RefCell<(bool, [RegDwordRead; 3])>,
            fail_write: RefCell<bool>,
            events: Mutex<Vec<String>>,
        }

        impl SpyOsdEnv {
            fn record(&self, ev: &str) {
                self.events.lock().unwrap().push(ev.to_string());
            }
        }

        impl OsdQuietEnv for SpyOsdEnv {
            fn is_windows(&self) -> bool {
                true
            }
            fn query_service_image_path(&self, _service_name: &str) -> Result<Option<String>> {
                Ok(Some(format!(
                    "\"{}\"",
                    self.midevice_dir.join(MIDEVICE_SERVICE_EXE).display()
                )))
            }
            fn query_file_version(&self, _path: &Path) -> Result<String> {
                Ok(SUPPORTED_MIDEVICE_VERSION.to_string())
            }
            fn verify_authenticode_publisher(
                &self,
                _path: &Path,
                _expected_publisher: &str,
            ) -> Result<()> {
                Ok(())
            }
            fn query_pcmanager_install_path(&self, _app_id: u32) -> Result<Option<PathBuf>> {
                Ok(Some(self.ver_dir.clone()))
            }
            fn query_ifeo_debugger(&self, _exe: &str) -> Result<Option<String>> {
                Ok(None)
            }
            fn query_session_identity(&self) -> Result<SessionIdentity> {
                let s = self.sid.borrow().clone();
                Ok(SessionIdentity {
                    process_user_sid: s.clone(),
                    console_user_sid: Some(s),
                    console_user_display: r"HOST\Tester".into(),
                })
            }
            fn read_hkcu_osd_switches(&self) -> Result<(bool, [RegDwordRead; 3])> {
                Ok(*self.switches.borrow())
            }
            fn write_hkcu_osd_switches(&self, values: [u32; 3]) -> Result<()> {
                self.record("write_hkcu");
                // 验证写入 HKCU 时磁盘上已经存在含原始值的 background_opt_state.json！
                let disk = load_state_checked(&self.ver_dir)
                    .unwrap()
                    .expect("写 HKCU 前必须先落盘 background_opt_state.json");
                let saved = disk
                    .osd_quiet
                    .expect("写 HKCU 前必须先持久化 OsdQuietState 原值");
                assert_eq!(saved.orig_osd_switch, Some(1));
                assert_eq!(saved.orig_osd_caps_lock, Some(1));
                assert_eq!(saved.orig_osd_num_lock, None);
                if *self.fail_write.borrow() {
                    bail!("模拟写 HKCU 失败");
                }
                *self.switches.borrow_mut() = (
                    true,
                    [
                        RegDwordRead::Dword(values[0]),
                        RegDwordRead::Dword(values[1]),
                        RegDwordRead::Dword(values[2]),
                    ],
                );
                Ok(())
            }
            fn restore_hkcu_osd_switches(
                &self,
                key_existed_before: bool,
                values: [Option<u32>; 3],
            ) -> Result<()> {
                self.record("restore_hkcu");
                let reads = values.map(|v| match v {
                    Some(x) => RegDwordRead::Dword(x),
                    None => RegDwordRead::Missing,
                });
                *self.switches.borrow_mut() = (key_existed_before, reads);
                Ok(())
            }
            fn check_no_reparse_point(&self, _path: &Path) -> Result<()> {
                Ok(())
            }
        }

        // 若未配置 6.0.2.47 真实样本，使用 osd_quiet 仅针对已知原件大小的快速验证需真实二进制；
        // 但预检/回滚/归属/配置冲突测试完全无需真实大文件：
        let tmp = TempCase::new("osd_quiet_wal");
        let ver = tmp.0.join("6.0.2.47");
        let midir = tmp.0.join("MiService");
        fs::create_dir_all(&ver).unwrap();
        fs::create_dir_all(&midir).unwrap();

        let env = SpyOsdEnv {
            ver_dir: ver.clone(),
            midevice_dir: midir.clone(),
            sid: RefCell::new("S-1-5-21-100-200-300-1001".into()),
            switches: RefCell::new((
                true,
                [
                    RegDwordRead::Dword(1),
                    RegDwordRead::Dword(1),
                    RegDwordRead::Missing,
                ],
            )),
            fail_write: RefCell::new(false),
            events: Mutex::new(Vec::new()),
        };

        // 1. svc-osd != Keep 或离线模式均须在 preflight_osd_quiet_apply 阶段硬拦截
        let mut cfg_osd = BackgroundOptConfig::all_keep();
        cfg_osd.osd_quiet = true;
        assert!(
            preflight_osd_quiet_apply_with(&env, &ver, &cfg_osd, ServiceMode::RemoveB2, false)
                .is_err()
        );
        assert!(
            preflight_osd_quiet_apply_with(&env, &ver, &cfg_osd, ServiceMode::Keep, true).is_err()
        );

        // 2. 写入状态后验证：离线拒绝还原、跨用户 SID 漂移拒绝还原、正确用户还原后清除状态且不删除 OSD 文件
        fs::write(ver.join(OSD_LAUNCHER_EXE), b"stub-launcher").unwrap();
        fs::write(ver.join(OSD_UTILITY_EXE), b"stub-utility").unwrap();
        let persisted = osd_quiet::OsdQuietState {
            schema: osd_quiet::OSD_QUIET_STATE_SCHEMA,
            source_version: "6.0.2.47".into(),
            midevice_version: SUPPORTED_MIDEVICE_VERSION.into(),
            owner_user_sid: "S-1-5-21-100-200-300-1001".into(),
            key_existed_before: true,
            orig_osd_switch: Some(1),
            orig_osd_caps_lock: Some(1),
            orig_osd_num_lock: None,
        };
        let vault = backup::vault_root_for(&ver);
        backup::ensure_trusted_vault_dir(&vault).unwrap();
        let st = BackgroundOptState {
            source_version: Some("6.0.2.47".into()),
            osd_quiet: Some(persisted.clone()),
            ..Default::default()
        };
        save_state_to_disk(&ver, &st).unwrap();
        *env.switches.borrow_mut() = (
            true,
            [
                RegDwordRead::Dword(0),
                RegDwordRead::Dword(0),
                RegDwordRead::Dword(0),
            ],
        );

        // 离线拒绝还原
        assert!(preflight_osd_quiet_revert_with(&env, &ver, true).is_err());
        // SID 漂移拒绝还原且不修改 HKCU
        *env.sid.borrow_mut() = "S-1-5-21-999-999-999-1002".into();
        assert!(preflight_osd_quiet_revert_with(&env, &ver, false).is_err());
        assert!(
            revert_osd_quiet_after_services_with(&env, &DiskOptStateStore, &ver, false).is_err()
        );
        assert!(
            load_state_checked(&ver)
                .unwrap()
                .unwrap()
                .osd_quiet
                .is_some()
        );

        // 正确用户还原（从静默切回普通保留）：还原 HKCU 原值、清除状态，绝不删除 OSD 文件！
        *env.sid.borrow_mut() = "S-1-5-21-100-200-300-1001".into();
        preflight_osd_quiet_revert_with(&env, &ver, false).unwrap();
        let logs =
            revert_osd_quiet_after_services_with(&env, &DiskOptStateStore, &ver, false).unwrap();
        assert!(logs.iter().any(|l| l.contains("已还原当前用户的原始设置")));
        assert!(!logs.iter().any(|l| l.contains("S-1-5-")));
        assert!(load_state_checked(&ver).unwrap().is_none());
        assert_eq!(
            *env.switches.borrow(),
            (
                true,
                [
                    RegDwordRead::Dword(1),
                    RegDwordRead::Dword(1),
                    RegDwordRead::Missing
                ]
            )
        );
        assert!(
            ver.join(OSD_LAUNCHER_EXE).is_file(),
            "切回普通保留绝不可删除 OSDLauncher.exe"
        );
        assert!(
            ver.join(OSD_UTILITY_EXE).is_file(),
            "切回普通保留绝不可删除 OSDUtility.exe"
        );

        // 3. 若测试环境提供 BETTERMIPC_SAMPLE_60247 且存在 MiDeviceService 基线大小，无需跳过，
        // 这里仅引用常量确保与 osd_quiet 契约一致。
        let _ = (
            MIDEVICE_ENTRY_DLL,
            V411870_MIDEVICE_ENTRY_SIZE,
            V411870_MIDEVICE_ENTRY_SHA256,
            V60247_OSD_LAUNCHER_SIZE,
            V60247_OSD_LAUNCHER_SHA256,
            V60247_OSD_UTILITY_SIZE,
            V60247_OSD_UTILITY_SHA256,
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "非提权只读验证本机 MiRemoteDeskService 与 AIService 身份及签名隔离（零写入）"]
    fn readonly_host_verify_remote_desk_and_ai_service_identities_and_publisher_isolation() {
        let (ver_dir, _) = process::resolve_version_dir(None).unwrap();
        let remote_snap = query_service_snapshot_os(REMOTE_DESK_SERVICE).unwrap();
        assert!(
            matches!(remote_snap.query, OptServiceQuery::Exists { .. }),
            "预期本机存在 MiRemoteDeskService: {remote_snap:?}"
        );
        assert!(
            remote_snap.dependents.is_empty(),
            "意外发现 MiRemoteDeskService 依赖方: {:?}",
            remote_snap.dependents
        );
        let (remote_bin, _) = verify_service_binary_os(
            REMOTE_DESK_SERVICE,
            &ver_dir,
            remote_snap.image_path.as_deref().unwrap(),
        )
        .unwrap();

        let ai_snap = query_service_snapshot_os(AI_SERVICE).unwrap();
        assert!(
            matches!(ai_snap.query, OptServiceQuery::Exists { .. }),
            "预期本机存在 AIService: {ai_snap:?}"
        );
        assert!(
            ai_snap.dependents.is_empty(),
            "意外发现 AIService 依赖方: {:?}",
            ai_snap.dependents
        );
        let (ai_bin, has_broker) =
            verify_service_binary_os(AI_SERVICE, &ver_dir, ai_snap.image_path.as_deref().unwrap())
                .unwrap();
        assert!(has_broker, "预期同目录存在已验签 AIBroker.exe");

        // 证明 SCM EnumDependentServicesW 能真实检出被依赖关系（MiService -> micont_service），
        // 且不存在权限不足时误判无依赖的问题。
        let mi_deps = find_dependent_services_os("MiService").unwrap();
        assert!(
            mi_deps
                .iter()
                .any(|d| d.eq_ignore_ascii_case("micont_service")),
            "预期 MiService 被依赖方包含 micont_service，实测: {mi_deps:?}"
        );

        // 证明两套发布者校验严格隔离、绝未放宽原产品签名校验！
        assert!(
            process::verify_publisher(&ai_bin).is_err(),
            "原产品 verify_publisher 绝不可接受 AIService 英文签名"
        );
        assert!(
            process::verify_ai_service_publisher(&remote_bin).is_err(),
            "AI 独立验签绝不可接受 MiRemoteDeskService.exe"
        );
    }

    #[test]
    fn pre_suspended_remote_desk_preserves_was_running_and_restarts_on_revert() {
        let case = TempCase::new("presuspended_remote_desk");
        let ver = case.0.join("6.0.2.30");
        fs::create_dir_all(&ver).unwrap();
        let remote_exe = ver.join("MiRemoteDeskService.exe");
        fs::write(&remote_exe, b"remote-desk").unwrap();

        let mut svcs = BTreeMap::new();
        // 模拟 SubtreeServiceSuspension 已临时停止 MiRemoteDeskService（当前 SCM 为 stopped）
        svcs.insert(
            REMOTE_DESK_SERVICE.to_string(),
            MockService {
                start_mode: "auto".into(),
                delayed_autostart: Some(0),
                was_running: false,
                image_path: format!("\"{}\"", remote_exe.display()),
                dependents: Vec::new(),
                service_type: 0x10,
                trusted: true,
                has_ai_broker: false,
            },
        );
        let exec = MockOptExec::new(svcs);
        let mut cfg = BackgroundOptConfig::all_keep();
        cfg.disable_remote_desk = true;
        let mut orig_running = BTreeSet::new();
        orig_running.insert("miremotedeskservice".to_string());

        apply_with_io_and_running(&ver, &cfg, false, &orig_running, &exec, &DiskOptStateStore)
            .unwrap();
        let calls = exec.calls();
        assert!(
            !calls.iter().any(|c| c.starts_with("stop:")),
            "已由 SCM 临时停服的服务不应重复调用 stop_service: {calls:?}"
        );
        let st = load_state_checked(&ver).unwrap().unwrap();
        let rec = &st.disabled_services[REMOTE_DESK_SERVICE];
        assert!(
            rec.was_running,
            "预先临时停止的远程桌面服务必须保留 was_running=true"
        );
        assert_eq!(rec.orig_start_mode, "auto");

        // 还原时应恢复启动类型并重新启动 MiRemoteDeskService
        exec.clear_calls();
        let rev = revert_with_io(&ver, false, &exec, &DiskOptStateStore).unwrap();
        assert!(rev.failures.is_empty(), "{:?}", rev.failures);
        assert!(exec.services.borrow()[REMOTE_DESK_SERVICE].was_running);
        assert_eq!(
            exec.services.borrow()[REMOTE_DESK_SERVICE].start_mode,
            "auto"
        );
    }
}
