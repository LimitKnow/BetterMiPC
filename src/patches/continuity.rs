//! 局域网互联修复：解决开机服务竞态与锁屏前提前启动导致的手机无法发现 / 无法连接问题。
//!
//! ## 双层修复机制
//! 1. **第一层（服务启动顺序与依赖）**：将 `micont_service` 配置为 `delayed-auto` 并添加对
//!    `MiService`（若存在且未被禁用）的依赖；对本机已安装且**未被禁用**的关联协同服务
//!    （`dist_service`、`DistributedService`、`handoff_service`）配置 `delayed-auto` 与对
//!    `micont_service` 的依赖，确保启动链为 `MiService -> micont_service -> 关联服务`。
//!    同时记录修改前后配置以校验修改归属，绝不覆盖用户/B1 禁用配置，也绝不复活已禁用或移除的服务。
//! 2. **第二层（用户登录桌面自愈守护任务）**：注册计划任务 `\BetterMiPC_ContinuityLogonGuard`
//!    （`LogonTrigger` 延迟 15 秒，以 `S-1-5-18` `NT AUTHORITY\SYSTEM` 最高权限运行，支持电池运行，
//!    内嵌 UTF-16LE `-EncodedCommand` 无磁盘外部脚本，互斥锁 `Global\BetterMiPC_ContinuityLogonGuard`）。
//!    严格按当前进程 PID 扫描日志（不回退旧 PID 日志），仅当服务未就绪或当前进程停留在 `account_id=0000`
//!    / 超时未登录态且重启前复核仍需修复时，才按依赖顺序重启恢复。

use crate::infra::backup;
use crate::patches::services;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

mod guard;
use guard::{GuardKind, GuardSpec, install_guard, remove_guard};

pub const CORE_SERVICE: &str = "micont_service";
pub const SSO_SERVICE: &str = "MiService";
pub const DEPENDENT_SERVICES: &[&str] = &["dist_service", "DistributedService", "handoff_service"];
pub const LOGON_TASK_NAME: &str = r"\BetterMiPC_ContinuityLogonGuard";

const STATE_FILE_NAME: &str = "continuity_fix_state.json";
const LOGON_GUARD_MUTEX: &str = r"Global\BetterMiPC_ContinuityLogonGuard";
const LOGON_TASK_DELAY: &str = "PT15S";
const LYRA_LOG_DIR: &str = r"C:\ProgramData\MI\Lyra\Log";
const MAX_LOG_SCAN_BYTES: u64 = 16 * 1024 * 1024;

static TEMP_XML_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceStartMode {
    Auto,
    DelayedAuto,
    Demand,
    Disabled,
}

impl ServiceStartMode {
    pub fn as_sc_arg(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::DelayedAuto => "delayed-auto",
            Self::Demand => "demand",
            Self::Disabled => "disabled",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "自动",
            Self::DelayedAuto => "自动(延迟启动)",
            Self::Demand => "手动",
            Self::Disabled => "已禁用",
        }
    }

    fn from_registry_values(start: u32, delayed: u32) -> Result<Self> {
        match start {
            2 if delayed != 0 => Ok(Self::DelayedAuto),
            2 => Ok(Self::Auto),
            3 => Ok(Self::Demand),
            4 => Ok(Self::Disabled),
            other => bail!("不支持的服务 Start 数值：{other}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedServiceConfig {
    pub name: String,
    pub start_mode: ServiceStartMode,
    pub dependencies: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_start_mode: Option<ServiceStartMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_dependencies: Option<Vec<String>>,
}

impl SavedServiceConfig {
    fn as_original_config(&self) -> Self {
        Self {
            name: self.name.clone(),
            start_mode: self.start_mode,
            dependencies: self.dependencies.clone(),
            applied_start_mode: None,
            applied_dependencies: None,
        }
    }

    fn same_effective_config(&self, other: &Self) -> bool {
        self.name.eq_ignore_ascii_case(&other.name)
            && self.start_mode == other.start_mode
            && self.dependencies == other.dependencies
    }

    fn matches_applied(&self, current: &Self) -> bool {
        match (&self.applied_start_mode, &self.applied_dependencies) {
            (Some(mode), Some(deps)) => {
                current.start_mode == *mode && &current.dependencies == deps
            }
            (Some(mode), None) => current.start_mode == *mode,
            // 旧版状态文件未保存 applied_*：校验当前配置是否仍符合原本期望的目标形态或原始形态，
            // 避免用户改为手动+其它依赖时被误判为可还原而覆盖外部修改。
            (None, _) => {
                if current.start_mode == ServiceStartMode::Disabled {
                    return false;
                }
                if self.same_effective_config(current) {
                    return true;
                }
                if self.name.eq_ignore_ascii_case(CORE_SERVICE) {
                    current.same_effective_config(&target_config_for(self, false))
                        || current.same_effective_config(&target_config_for(self, true))
                } else {
                    current.same_effective_config(&target_config_for(self, false))
                }
            }
        }
    }
}

/// 仅在操作未提交时允许识别两步配置写入的中间态。
/// 保存变更前和计划写入的值，避免将用户事后的单字段修改误认为中断。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ConfigWrite {
    before: SavedServiceConfig,
    after: SavedServiceConfig,
}

impl ConfigWrite {
    fn matches(&self, current: &SavedServiceConfig) -> bool {
        self.before.same_effective_config(current) || self.after.same_effective_config(current)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuityFixState {
    #[serde(default)]
    pub modified_services: Vec<SavedServiceConfig>,
    #[serde(default)]
    pub conflicts: Vec<SavedServiceConfig>,
    #[serde(default)]
    pub logon_task_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    guard_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_guard: Option<String>,
    /// 在替换已核实的旧版任务前，将原定义和注册意图一起原子写入受保护的保险箱。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy_guard_xml: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_writes: Vec<ConfigWrite>,
    #[serde(default)]
    pub pending_restart_services: Vec<String>,
    #[serde(default)]
    pub started_disabled_services: Vec<String>,
}

impl ContinuityFixState {
    fn owns_current(&self, saved: &SavedServiceConfig, current: &SavedServiceConfig) -> bool {
        saved.matches_applied(current) || self.pending_writes.iter().any(|w| w.matches(current))
    }

    fn forget_write(&mut self, name: &str) {
        self.pending_writes
            .retain(|w| !w.before.name.eq_ignore_ascii_case(name));
    }

    fn write_config(
        &mut self,
        version_dir: &Path,
        before: &SavedServiceConfig,
        after: &SavedServiceConfig,
        exec: &dyn ContinuityExecutor,
    ) -> Result<()> {
        let mut current = before.as_original_config();
        // SCM 分两次更新。每次仅改一个字段，校验该步后再记入下一步的写前状态。
        if current.start_mode != after.start_mode {
            let mut step = current.clone();
            step.start_mode = after.start_mode;
            self.write_step(version_dir, &current, &step, exec)?;
            current = step;
        }
        if current.dependencies != after.dependencies {
            self.write_step(version_dir, &current, after, exec)?;
        }
        Ok(())
    }

    fn write_step(
        &mut self,
        version_dir: &Path,
        before: &SavedServiceConfig,
        after: &SavedServiceConfig,
        exec: &dyn ContinuityExecutor,
    ) -> Result<()> {
        self.forget_write(&before.name);
        self.pending_writes.push(ConfigWrite {
            before: before.as_original_config(),
            after: after.as_original_config(),
        });
        save_state(version_dir, self)?;
        if !exec
            .query_service_config(&before.name)?
            .is_some_and(|c| c.same_effective_config(before))
        {
            bail!("互联服务 {} 配置在写入前发生变化，已停止操作", before.name);
        }
        exec.configure_service(after)?;
        if !exec
            .query_service_config(&after.name)?
            .is_some_and(|c| c.same_effective_config(after))
        {
            bail!("互联服务 {} 配置写入后未能核实，已保留重试记录", after.name);
        }
        self.forget_write(&before.name);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.modified_services.is_empty()
            && !self.logon_task_installed
            && self.pending_guard.is_none()
            && self.legacy_guard_xml.is_none()
            && self.pending_writes.is_empty()
            && self.pending_restart_services.is_empty()
            && self.started_disabled_services.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceRuntimeState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContinuityStatus {
    pub service_installed: bool,
    pub service_configured: bool,
    pub logon_task_installed: bool,
    pub boot_race_detected: bool,
    pub has_saved_state: bool,
    pub summary: String,
}

trait ContinuityExecutor {
    fn query_service_config(&self, name: &str) -> Result<Option<SavedServiceConfig>>;
    fn query_service_runtime_state(&self, name: &str) -> Result<ServiceRuntimeState>;
    fn configure_service(&self, cfg: &SavedServiceConfig) -> Result<()>;
    fn stop_service(&self, name: &str) -> Result<()>;
    fn start_service(&self, name: &str) -> Result<()>;
    fn query_task_exists(&self, task_name: &str) -> Result<bool>;
    fn task_definition(&self, task_name: &str) -> Result<Option<String>>;
    fn create_task_from_xml(
        &self,
        vault_root: &Path,
        task_name: &str,
        xml_bytes: &[u8],
    ) -> Result<()>;
    fn delete_task(&self, task_name: &str, expected_xml: &str) -> Result<bool>;
    fn query_running_pid(&self, name: &str) -> Option<u32>;
    fn powershell_path(&self) -> Result<PathBuf>;
    fn sleep(&self, dur: Duration);
}

struct RealContinuityExecutor;

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn validate_continuity_service_name(svc: &str) -> Result<()> {
    if svc.is_empty()
        || svc.len() > 128
        || svc.contains("..")
        || !svc
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!("安全护栏拦截：非法服务名 ({svc})");
    }
    Ok(())
}

fn validate_continuity_task_name(task: &str) -> Result<()> {
    if !task.starts_with('\\')
        || task.len() < 2
        || task.len() > 200
        || task.contains("..")
        || task.contains('/')
        || task
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\'' | '<' | '>' | '|' | '?' | '*'))
    {
        bail!("安全护栏拦截：非法计划任务名 ({task})");
    }
    Ok(())
}

fn run_system32_tool(exe_rel: &str, args: &[&str]) -> Result<(bool, Option<i32>, String)> {
    let exe_path = services::resolve_trusted_system32_rel(exe_rel)?;
    let out = Command::new(&exe_path)
        .args(args)
        .output()
        .with_context(|| format!("执行系统工具失败: {}", exe_path.display()))?;
    let stdout = services::decode_console_bytes(&out.stdout);
    let stderr = services::decode_console_bytes(&out.stderr);
    let text = format!("{stdout}{stderr}").trim().to_string();
    Ok((out.status.success(), out.status.code(), text))
}

#[cfg(windows)]
fn read_service_config_from_registry(name: &str) -> Result<Option<SavedServiceConfig>> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    validate_continuity_service_name(name)?;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
    let key = match hklm.open_subkey_with_flags(&subkey, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("读取服务注册表失败: {name}")),
    };

    let optional_dword = |value: &str| -> Result<u32> {
        match key.get_value(value) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e).with_context(|| format!("读取服务 {name} 的 {value} 失败")),
        }
    };
    let delete_flag = optional_dword("DeleteFlag")?;
    if delete_flag != 0 {
        let (ok, code, txt) = run_system32_tool("sc.exe", &["qc", name])?;
        if !ok
            && (code == Some(1060)
                || (!services::is_access_denied_text(&txt) && txt.contains("1060")))
        {
            bail!(
                "服务 {name} 存在孤儿待删注册表键（SCM=1060 且 DeleteFlag=1），请先核对保险箱或运行 BetterMiPC_CLI recover-service-backup 清理残留后再试"
            );
        }
        bail!(
            "服务 {name} 正在等待删除（SCM 仍持有记录），已中止互联操作，请先彻底退出小米电脑管家或重启后重试"
        );
    }

    let start: u32 = key
        .get_value("Start")
        .with_context(|| format!("读取服务 {name} Start 键值失败"))?;
    let delayed = optional_dword("DelayedAutostart")?;
    let start_mode = ServiceStartMode::from_registry_values(start, delayed)?;

    // sc config depend= 会整体替换服务和组依赖。组依赖未纳入快照时不能改写。
    match key.get_value::<Vec<String>, _>("DependOnGroup") {
        Ok(groups) if groups.iter().any(|name| !name.is_empty()) => {
            bail!("服务 {name} 含未纳入快照的组依赖，已停止互联操作")
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("读取服务 {name} 组依赖失败")),
    }
    let deps_raw: Vec<String> = match key.get_value::<Vec<String>, _>("DependOnService") {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("读取服务 {name} 依赖失败")),
    };

    let mut dependencies = Vec::new();
    for dep in deps_raw {
        let trimmed = dep.trim();
        if !trimmed.is_empty() {
            validate_continuity_service_name(trimmed)?;
            dependencies.push(trimmed.to_string());
        }
    }

    Ok(Some(SavedServiceConfig {
        name: name.to_string(),
        start_mode,
        dependencies,
        applied_start_mode: None,
        applied_dependencies: None,
    }))
}

#[cfg(not(windows))]
fn read_service_config_from_registry(_name: &str) -> Result<Option<SavedServiceConfig>> {
    Ok(None)
}

fn parse_sc_query_state(text: &str) -> ServiceRuntimeState {
    for line in text.lines() {
        let upper = line.to_ascii_uppercase();
        if upper.contains("STATE") || line.contains("状态") {
            if upper.contains("STOP_PENDING") {
                return ServiceRuntimeState::StopPending;
            }
            if upper.contains("START_PENDING") {
                return ServiceRuntimeState::StartPending;
            }
            if upper.contains("STOPPED") {
                return ServiceRuntimeState::Stopped;
            }
            if upper.contains("RUNNING") {
                return ServiceRuntimeState::Running;
            }
        }
    }
    ServiceRuntimeState::Other
}

impl ContinuityExecutor for RealContinuityExecutor {
    fn query_service_config(&self, name: &str) -> Result<Option<SavedServiceConfig>> {
        let Some(cfg) = read_service_config_from_registry(name)? else {
            return Ok(None);
        };
        let (ok, code, txt) = run_system32_tool("sc.exe", &["qc", name])?;
        if !ok {
            if code == Some(1060)
                || (!services::is_access_denied_text(&txt) && txt.contains("1060"))
            {
                bail!("服务 {name} 有注册表记录但 SCM 尚未加载，请重启后再核对依赖");
            }
            if code == Some(1072)
                || (!services::is_access_denied_text(&txt) && txt.contains("1072"))
            {
                bail!(
                    "服务 {name} 正在等待删除（SCM 仍持有记录），已中止互联操作，请先彻底退出小米电脑管家或重启后重试"
                );
            }
            bail!("查询服务 {name} SCM 配置失败 (code={code:?}): {txt}");
        }
        Ok(Some(cfg))
    }

    fn query_service_runtime_state(&self, name: &str) -> Result<ServiceRuntimeState> {
        validate_continuity_service_name(name)?;
        let (ok, code, txt) = run_system32_tool("sc.exe", &["query", name])?;
        if !ok {
            if code == Some(1060)
                || (!services::is_access_denied_text(&txt) && txt.contains("1060"))
            {
                return Ok(ServiceRuntimeState::Stopped);
            }
            bail!("查询服务 {name} 运行状态失败 (code={code:?}): {txt}");
        }
        Ok(parse_sc_query_state(&txt))
    }

    fn configure_service(&self, cfg: &SavedServiceConfig) -> Result<()> {
        validate_continuity_service_name(&cfg.name)?;
        for dep in &cfg.dependencies {
            validate_continuity_service_name(dep)?;
        }
        let current = self
            .query_service_config(&cfg.name)?
            .context("写入前服务已不可用")?;
        if current.start_mode != cfg.start_mode {
            if current.dependencies != cfg.dependencies {
                bail!("服务 {} 在写入时发生外部更改，已停止", cfg.name);
            }
            let (ok, code, txt) = run_system32_tool(
                "sc.exe",
                &["config", &cfg.name, "start=", cfg.start_mode.as_sc_arg()],
            )?;
            if !ok {
                bail!("修改服务 {} 启动类型失败 (code={code:?}): {txt}", cfg.name);
            }
            return Ok(());
        }
        if current.dependencies == cfg.dependencies {
            return Ok(());
        }

        let dep_joined = if cfg.dependencies.is_empty() {
            "/".to_string()
        } else {
            cfg.dependencies.join("/")
        };
        let (ok2, code2, txt2) =
            run_system32_tool("sc.exe", &["config", &cfg.name, "depend=", &dep_joined])?;
        if !ok2 {
            bail!(
                "修改服务 {} 依赖 ({dep_joined}) 失败 (code={code2:?}): {txt2}",
                cfg.name
            );
        }
        Ok(())
    }

    fn stop_service(&self, name: &str) -> Result<()> {
        validate_continuity_service_name(name)?;
        let initial = self.query_service_runtime_state(name)?;
        if initial == ServiceRuntimeState::Stopped {
            return Ok(());
        }
        if initial != ServiceRuntimeState::StopPending {
            let (ok, code, txt) = run_system32_tool("sc.exe", &["stop", name])?;
            if !ok
                && code != Some(1062)
                && code != Some(1060)
                && !txt.contains("1062")
                && !txt.contains("1060")
            {
                bail!("停止服务 {name} 失败 (code={code:?}): {txt}");
            }
        }
        for _ in 0..40 {
            if self.query_service_runtime_state(name)? == ServiceRuntimeState::Stopped {
                return Ok(());
            }
            self.sleep(Duration::from_millis(250));
        }
        bail!("停止服务 {name} 超时（10 秒后仍未进入 STOPPED 状态）");
    }

    fn start_service(&self, name: &str) -> Result<()> {
        validate_continuity_service_name(name)?;
        for _ in 0..40 {
            if self.query_service_runtime_state(name)? != ServiceRuntimeState::StopPending {
                break;
            }
            self.sleep(Duration::from_millis(250));
        }
        match self.query_service_runtime_state(name)? {
            ServiceRuntimeState::Running => return Ok(()),
            ServiceRuntimeState::StopPending => {
                bail!("服务 {name} 仍处于 STOP_PENDING 状态，无法启动");
            }
            ServiceRuntimeState::StartPending => {}
            ServiceRuntimeState::Stopped | ServiceRuntimeState::Other => {
                let (ok, code, txt) = run_system32_tool("sc.exe", &["start", name])?;
                if !ok && code != Some(1056) && !txt.contains("1056") {
                    bail!("启动服务 {name} 失败 (code={code:?}): {txt}");
                }
            }
        }
        for _ in 0..40 {
            if self.query_service_runtime_state(name)? == ServiceRuntimeState::Running {
                return Ok(());
            }
            self.sleep(Duration::from_millis(250));
        }
        bail!("启动服务 {name} 超时（10 秒后仍未进入 RUNNING 状态）");
    }

    fn query_task_exists(&self, task_name: &str) -> Result<bool> {
        Ok(self.task_definition(task_name)?.is_some())
    }

    fn task_definition(&self, task_name: &str) -> Result<Option<String>> {
        validate_continuity_task_name(task_name)?;
        let out = Command::new(services::resolve_trusted_system32_rel("schtasks.exe")?)
            .args(["/Query", "/TN", task_name, "/XML"])
            .output()?;
        if out.status.success() {
            let bytes = services::normalize_task_xml_to_utf16le(&out.stdout)?;
            let xml = services::decode_utf16_bom(&bytes)?.context("守护任务 XML 编码未知")?;
            return Ok(Some(xml));
        }
        let code = out.status.code();
        let txt = services::decode_console_bytes(&out.stdout)
            + &services::decode_console_bytes(&out.stderr);
        let lower = txt.to_ascii_lowercase();
        if !services::is_access_denied_text(&txt)
            && (lower.contains("cannot find the file")
                || lower.contains("cannot find the path")
                || txt.contains("找不到指定的文件")
                || txt.contains("找不到指定的路径"))
        {
            return Ok(None);
        }
        bail!("查询计划任务 {task_name} 失败 (code={code:?}): {txt}");
    }

    fn create_task_from_xml(
        &self,
        vault_root: &Path,
        task_name: &str,
        xml_bytes: &[u8],
    ) -> Result<()> {
        validate_continuity_task_name(task_name)?;
        services::validate_task_xml_bytes(xml_bytes, Some(task_name))?;

        backup::ensure_trusted_vault_dir(vault_root)?;
        let tasks_dir = vault_root.join("tasks");
        backup::ensure_no_reparse_point(&tasks_dir)?;
        fs::create_dir_all(&tasks_dir)
            .with_context(|| format!("创建计划任务临时目录失败: {}", tasks_dir.display()))?;
        backup::ensure_no_reparse_point(&tasks_dir)?;

        let seq = TEMP_XML_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = tasks_dir.join(format!(
            ".bettermipc_continuity_guard.{}.{seq}.tmp.xml",
            std::process::id()
        ));
        let _guard = TempFileGuard(tmp_path.clone());
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .with_context(|| format!("写入临时计划任务 XML 失败: {}", tmp_path.display()))?;
            f.write_all(xml_bytes)?;
            f.sync_all()?;
        }

        let tmp_str = tmp_path.to_string_lossy().to_string();
        let (ok, code, txt) = run_system32_tool(
            "schtasks.exe",
            &["/Create", "/TN", task_name, "/XML", &tmp_str],
        )?;
        if !ok {
            bail!("注册登录守护计划任务 {task_name} 失败 (code={code:?}): {txt}");
        }
        Ok(())
    }

    fn delete_task(&self, task_name: &str, expected_xml: &str) -> Result<bool> {
        validate_continuity_task_name(task_name)?;
        if self.task_definition(task_name)?.as_deref() != Some(expected_xml) {
            bail!("登录守护任务在删除前发生变化，已停止操作");
        }
        let (ok, code, txt) =
            run_system32_tool("schtasks.exe", &["/Delete", "/TN", task_name, "/F"])?;
        if !ok {
            bail!("删除计划任务 {task_name} 失败 (code={code:?}): {txt}");
        }
        Ok(true)
    }

    fn query_running_pid(&self, name: &str) -> Option<u32> {
        validate_continuity_service_name(name).ok()?;
        let (ok, _, txt) = run_system32_tool("sc.exe", &["queryex", name]).ok()?;
        if !ok {
            return None;
        }
        parse_sc_queryex_pid(&txt)
    }

    fn powershell_path(&self) -> Result<PathBuf> {
        services::resolve_trusted_system32_rel(r"WindowsPowerShell\v1.0\powershell.exe")
    }

    fn sleep(&self, dur: Duration) {
        std::thread::sleep(dur);
    }
}

fn parse_sc_queryex_pid(text: &str) -> Option<u32> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((left, right)) = trimmed.split_once(':')
            && left.trim().eq_ignore_ascii_case("PID")
        {
            return right.trim().parse::<u32>().ok().filter(|&p| p > 0);
        }
    }
    None
}

fn state_file_path(version_dir: &Path) -> PathBuf {
    backup::vault_root_for(version_dir).join(STATE_FILE_NAME)
}

pub fn load_state(version_dir: &Path) -> ContinuityFixState {
    let p = state_file_path(version_dir);
    fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn load_state_checked(version_dir: &Path) -> Result<ContinuityFixState> {
    load_state_strict_if_exists(version_dir)
}

fn load_state_strict_if_exists(version_dir: &Path) -> Result<ContinuityFixState> {
    let p = state_file_path(version_dir);
    backup::ensure_no_reparse_point(&backup::vault_root_for(version_dir))?;
    backup::ensure_no_reparse_point(&p)?;
    let raw = match fs::read_to_string(&p) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("读取局域网互联修复状态文件失败: {}", p.display()));
        }
    };
    let state: ContinuityFixState = serde_json::from_str(&raw)
        .with_context(|| format!("解析局域网互联修复状态文件失败: {}", p.display()))?;
    for svc in &state.modified_services {
        if !svc.name.eq_ignore_ascii_case(CORE_SERVICE)
            && !DEPENDENT_SERVICES
                .iter()
                .any(|n| svc.name.eq_ignore_ascii_case(n))
        {
            bail!("互联修复状态包含不属于此功能的服务，拒绝写入系统");
        }
    }
    for op in &state.pending_writes {
        if op.before.name != op.after.name
            || !state
                .modified_services
                .iter()
                .any(|s| s.name == op.before.name)
        {
            bail!("互联修复状态的待处理记录不完整，请核对备份");
        }
    }
    Ok(state)
}

fn service_is_usable(exec: &dyn ContinuityExecutor, name: &str) -> Result<bool> {
    Ok(matches!(
        exec.query_service_config(name)?,
        Some(cfg) if cfg.start_mode != ServiceStartMode::Disabled
    ))
}

fn save_state(version_dir: &Path, state: &ContinuityFixState) -> Result<()> {
    let vault = backup::vault_root_for(version_dir);
    let p = state_file_path(version_dir);
    if state.is_empty() && state.conflicts.is_empty() {
        if p.is_file() {
            backup::ensure_no_reparse_point(&p)?;
            fs::remove_file(&p)
                .with_context(|| format!("删除空局域网互联修复状态文件失败: {}", p.display()))?;
        }
        return Ok(());
    }
    backup::ensure_trusted_vault_dir(&vault)?;
    let json = serde_json::to_string_pretty(state)?;
    backup::write_file_atomic(&p, json.as_bytes())
}

pub fn detect_status(version_dir: &Path) -> ContinuityStatus {
    detect_status_with_executor(version_dir, &RealContinuityExecutor)
}

fn detect_status_with_executor(
    version_dir: &Path,
    exec: &dyn ContinuityExecutor,
) -> ContinuityStatus {
    let saved = load_state_checked(version_dir);
    let has_saved_state = saved.as_ref().is_ok_and(|s| !s.is_empty());
    let guard = saved
        .and_then(|state| GuardSpec::new(version_dir, exec)?.check(&state, exec))
        .map(|found| found.map(|(kind, _)| kind));
    let logon_task_installed = matches!(guard, Ok(Some(GuardKind::Managed)));
    let core = match exec.query_service_config(CORE_SERVICE) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return ContinuityStatus {
                service_installed: false,
                service_configured: false,
                logon_task_installed,
                boot_race_detected: false,
                has_saved_state,
                summary: format!("未检测到 {CORE_SERVICE} 服务"),
            };
        }
        Err(e) => {
            return ContinuityStatus {
                service_installed: false,
                service_configured: false,
                logon_task_installed: false,
                boot_race_detected: false,
                has_saved_state,
                summary: format!("查询失败 ({e:#})"),
            };
        }
    };

    let sso = service_is_usable(exec, SSO_SERVICE);
    let sso_usable = matches!(sso, Ok(true));
    let target_core = target_config_for(&core, sso_usable);
    let broken_sso_dep = matches!(sso, Ok(false)) && has_dep_ci(&core.dependencies, SSO_SERVICE);
    let service_configured =
        sso.is_ok() && core.same_effective_config(&target_core) && !broken_sso_dep;
    // 未启用本安装目录的守护时，状态查询也不打开账号诊断日志。
    let race = logon_task_installed
        .then(|| detect_latest_boot_race(exec))
        .flatten();
    let boot_race_detected = race == Some(true);
    let mut summary = format_status_summary(
        &core,
        service_configured,
        logon_task_installed,
        has_saved_state,
        broken_sso_dep,
        boot_race_detected,
    );
    if sso.is_err() {
        summary.push_str("；MiService 状态未知，无法核实依赖");
    }
    // GUI 单行状态栏会截断长文本，优先显示迁移或冲突提示。
    match guard {
        Ok(Some(GuardKind::Legacy)) => {
            summary.insert_str(0, "检测到 v1.0.3 登录守护，启用双层自愈时将备份并迁移；")
        }
        Ok(Some(GuardKind::Recoverable)) => {
            summary.insert_str(0, "检测到当前安装的登录守护，启用双层自愈可恢复管理记录；")
        }
        Err(_) => summary.insert_str(0, "同名登录守护任务查询失败或归属冲突；"),
        _ => {}
    }
    if logon_task_installed && race.is_none() {
        summary.push_str("；账号初始化状态未知（无法核实当前进程或日志）");
    }

    ContinuityStatus {
        service_installed: true,
        service_configured,
        logon_task_installed,
        boot_race_detected,
        has_saved_state,
        summary,
    }
}

fn format_status_summary(
    core: &ServiceConfigAlias,
    service_configured: bool,
    logon_task_installed: bool,
    has_saved_state: bool,
    broken_sso_dep: bool,
    boot_race_detected: bool,
) -> String {
    let deps_text = if core.dependencies.is_empty() {
        "无依赖".to_string()
    } else {
        format!("依赖 {}", core.dependencies.join(", "))
    };
    let backup_text = if has_saved_state {
        "；已留存还原记录"
    } else {
        ""
    };
    let base = if service_configured && logon_task_installed {
        format!(
            "已修复（{}，{}；已注册登录自检守护{backup_text}）",
            core.start_mode.label(),
            deps_text
        )
    } else if service_configured {
        format!(
            "部分修复（{}，{}；当前版本登录守护尚未确认启用{backup_text}）",
            core.start_mode.label(),
            deps_text
        )
    } else {
        let task_note = if logon_task_installed {
            "；已存在登录守护任务"
        } else {
            ""
        };
        let incomplete_note = if has_saved_state {
            "；存在历史/待修复状态记录"
        } else {
            ""
        };
        format!(
            "未修复（{}，{}{task_note}{incomplete_note}）",
            core.start_mode.label(),
            deps_text
        )
    };

    let mut out = base;
    if broken_sso_dep {
        out.push_str(&format!("；⚠ 仍依赖已禁用/缺失的 {SSO_SERVICE}"));
    }
    if boot_race_detected {
        out.push_str(" ⚠ 检测到开机/锁屏账号初始化超时或卡在未登录态(0000)");
    }
    out
}

type ServiceConfigAlias = SavedServiceConfig;

fn has_dep_ci(deps: &[String], target: &str) -> bool {
    deps.iter().any(|d| d.eq_ignore_ascii_case(target))
}

fn push_unique_ci(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|x| x.eq_ignore_ascii_case(item)) {
        list.push(item.to_string());
    }
}

/// 在应用预设可能关闭窗口或提交补丁之前，只读核对守护任务。关闭时不接管无记录的任务。
/// 仅在完整比对安装根、任务定义及原有摘要后保留管理凭据。
/// 不迁移服务配置、原任务 XML、待办操作或冲突记录。
pub(crate) fn inspect_upgrade(
    dir: &Path,
    offline: bool,
    audit: &mut services::UpgradeAudit,
) -> Result<Option<String>> {
    let state = load_state_checked(dir)?;
    if state.pending_guard.is_some()
        || state.legacy_guard_xml.is_some()
        || !state.pending_writes.is_empty()
        || !state.pending_restart_services.is_empty()
        || !state.conflicts.is_empty()
    {
        bail!("互联修复存在未完成写入、重启或冲突记录，请先在原版本核实");
    }
    if offline {
        if !state.is_empty() || state.guard_sha256.is_some() {
            bail!("离线保险箱含互联服务或登录守护记录，拒绝混用");
        }
        return Ok(None);
    }
    inspect_guard_and_services(dir, &state, audit, &RealContinuityExecutor)
}

fn inspect_guard_and_services(
    dir: &Path,
    state: &ContinuityFixState,
    audit: &mut services::UpgradeAudit,
    exec: &dyn ContinuityExecutor,
) -> Result<Option<String>> {
    for saved in &state.modified_services {
        let status = match exec.query_service_config(&saved.name)? {
            None => "已不存在",
            Some(current) if saved.same_effective_config(&current) => "符合原配置",
            Some(current) if saved.matches_applied(&current) => "仍符合旧自愈设置",
            Some(_) => "配置已变化，不重放旧设置",
        };
        audit
            .notes
            .push(format!("互联依赖 {} · {status}", saved.name));
    }
    let current = GuardSpec::new(dir, exec)?.check(state, exec)?;
    let (note, receipt) = match current {
        Some((GuardKind::Managed, xml)) => (
            "已核实安装根与定义，切换仅保留管理摘要。若要保留守护，应用前请勾选互联自愈",
            Some(format!("{:x}", Sha256::digest(xml.trim().as_bytes()))),
        ),
        Some((GuardKind::Recoverable, _)) => {
            ("定义匹配但缺少归属记录，如需接管请单独启用自愈", None)
        }
        Some((GuardKind::Legacy, _)) => ("已识别旧模板，如需迁移请单独启用自愈", None),
        None if state.logon_task_installed => ("旧记录存在，当前任务已缺失，不自动重建", None),
        None => ("未安装", None),
    };
    audit.notes.push(format!("登录守护 · {note}"));
    Ok(receipt)
}

pub(crate) fn save_guard_receipt(vault: &Path, digest: String) -> Result<()> {
    let state = ContinuityFixState {
        logon_task_installed: true,
        guard_sha256: Some(digest),
        ..Default::default()
    };
    backup::create_file_atomic(
        &vault.join(STATE_FILE_NAME),
        &serde_json::to_vec_pretty(&state)?,
    )
}

pub(crate) fn preflight_guard(version_dir: &Path, enable: bool) -> Result<()> {
    preflight_guard_with_executor(version_dir, enable, &RealContinuityExecutor)
}

fn preflight_guard_with_executor(
    version_dir: &Path,
    enable: bool,
    exec: &dyn ContinuityExecutor,
) -> Result<()> {
    let state = load_state_strict_if_exists(version_dir)?;
    if enable || state.logon_task_installed || state.pending_guard.is_some() {
        let guard = GuardSpec::new(version_dir, exec)?.check(&state, exec)?;
        if !enable && matches!(guard, Some((GuardKind::Recoverable, _))) {
            bail!("守护任务缺少对应的管理记录，已保留任务");
        }
    }
    Ok(())
}

fn target_config_for(current: &SavedServiceConfig, sso_usable: bool) -> SavedServiceConfig {
    let mut deps = current.dependencies.clone();
    let required_dep = if current.name.eq_ignore_ascii_case(CORE_SERVICE) {
        sso_usable.then_some(SSO_SERVICE)
    } else if DEPENDENT_SERVICES
        .iter()
        .any(|name| current.name.eq_ignore_ascii_case(name))
    {
        Some(CORE_SERVICE)
    } else {
        None
    };

    if let Some(dep) = required_dep
        && !deps.iter().any(|d| d.eq_ignore_ascii_case(dep))
    {
        deps.push(dep.to_string());
    }

    SavedServiceConfig {
        name: current.name.clone(),
        start_mode: ServiceStartMode::DelayedAuto,
        dependencies: deps,
        applied_start_mode: None,
        applied_dependencies: None,
    }
}

#[cfg(test)]
fn plan_target_configs(
    existing: &[SavedServiceConfig],
    sso_usable: bool,
) -> Vec<SavedServiceConfig> {
    existing
        .iter()
        .filter(|cfg| {
            cfg.name.eq_ignore_ascii_case(CORE_SERVICE)
                || cfg.start_mode != ServiceStartMode::Disabled
        })
        .map(|cfg| target_config_for(cfg, sso_usable))
        .collect()
}

pub(crate) fn apply(
    version_dir: &Path,
    enable: bool,
    files_only: bool,
    restart_services: bool,
) -> Result<Vec<String>> {
    apply_with_executor(
        version_dir,
        enable,
        files_only,
        restart_services,
        &RealContinuityExecutor,
    )
}

pub(crate) fn revert(
    version_dir: &Path,
    files_only: bool,
    restart_services: bool,
) -> Result<Vec<String>> {
    revert_with_executor(
        version_dir,
        files_only,
        restart_services,
        &RealContinuityExecutor,
    )
}

/// 在 `ops::apply_all` 重新计算 B1/B2 策略前，先把此前由互联修复改过的关联协同服务
/// （`DEPENDENT_SERVICES`）还原回基线（保留守护任务与受保护的 `micont_service` 配置，且不重启服务），
/// 避免 `services::apply` 误将延迟配置当成出厂基线保存。
pub(crate) fn revert_services_before_reapply(version_dir: &Path) -> Result<Vec<String>> {
    revert_services_before_reapply_with_executor(version_dir, &RealContinuityExecutor)
}

fn revert_services_before_reapply_with_executor(
    version_dir: &Path,
    exec: &dyn ContinuityExecutor,
) -> Result<Vec<String>> {
    let mut state = load_state_strict_if_exists(version_dir)?;
    let mut logs = Vec::new();
    restore_configs(version_dir, &mut state, true, false, exec, &mut logs)?;
    Ok(logs)
}

/// 归属、写前记录和逐项提交由预设切换与完整还原共用。
fn restore_configs(
    version_dir: &Path,
    state: &mut ContinuityFixState,
    dependents_only: bool,
    restart: bool,
    exec: &dyn ContinuityExecutor,
    logs: &mut Vec<String>,
) -> Result<()> {
    for saved in state.modified_services.clone() {
        let name = &saved.name;
        let core = name.eq_ignore_ascii_case(CORE_SERVICE);
        if dependents_only && core {
            continue;
        }
        let Some(current) = exec.query_service_config(name)? else {
            logs.push(format!(
                "• 局域网互联服务 {name} 暂不存在，已保留还原记录以便后续重试"
            ));
            continue;
        };
        if !current.same_effective_config(&saved) && !state.owns_current(&saved, &current) {
            if !state
                .conflicts
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(name))
            {
                state.conflicts.push(saved.clone());
            }
            logs.push(format!(
                "⚠ [归属保护] {name} 已被外部修改，跳过覆盖还原并保留冲突记录"
            ));
        } else {
            if !current.same_effective_config(&saved) {
                state.write_config(version_dir, &current, &saved.as_original_config(), exec)?;
            }
            state
                .conflicts
                .retain(|c| !c.name.eq_ignore_ascii_case(name));
            if restart && core {
                if saved.start_mode == ServiceStartMode::Disabled {
                    push_unique_ci(&mut state.started_disabled_services, name);
                } else {
                    push_unique_ci(&mut state.pending_restart_services, name);
                }
            }
            logs.push(format!(
                "✓ 已还原局域网互联服务原始配置: {name} ({})",
                saved.start_mode.as_sc_arg()
            ));
        }
        state.forget_write(name);
        state
            .modified_services
            .retain(|s| !s.name.eq_ignore_ascii_case(name));
        save_state(version_dir, state)?;
    }
    Ok(())
}

fn apply_with_executor(
    version_dir: &Path,
    enable: bool,
    files_only: bool,
    restart_services: bool,
    exec: &dyn ContinuityExecutor,
) -> Result<Vec<String>> {
    if files_only {
        return Ok(vec![
            "• [--files-only] 跳过系统级局域网互联服务与登录守护计划任务变更".into(),
        ]);
    }

    if !enable {
        let state = load_state_strict_if_exists(version_dir)?;
        if !state.is_empty() {
            return revert_with_executor(version_dir, false, restart_services, exec);
        }
        return Ok(vec!["• 局域网互联修复已设为关闭（跳过）".into()]);
    }

    let Some(core) = exec.query_service_config(CORE_SERVICE)? else {
        return Ok(vec![format!(
            "⚠ 未检测到 {CORE_SERVICE} 服务，已跳过局域网互联修复（若因官方安装超时自删导致缺失，请先点击 GUI「一键修复互联服务」或运行 BetterMiPC_CLI repair-micont）"
        )]);
    };

    // 仅当 MiService 存在且未被禁用时，才将其纳入 micont_service 依赖。
    let sso_usable = service_is_usable(exec, SSO_SERVICE)?;
    let mut current_configs = vec![core];
    for &dep in DEPENDENT_SERVICES {
        if let Some(cfg) = exec.query_service_config(dep)?
            && cfg.start_mode != ServiceStartMode::Disabled
        {
            current_configs.push(cfg);
        }
    }

    let mut state = load_state_strict_if_exists(version_dir)?;
    let spec = GuardSpec::new(version_dir, exec)?;
    spec.check(&state, exec)?;

    let mut logs = Vec::new();
    let mut configured = Vec::new();
    for cur in &current_configs {
        let mut tgt = target_config_for(cur, sso_usable);
        let prior = state
            .modified_services
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(&cur.name))
            .cloned();
        if cur.name.eq_ignore_ascii_case(CORE_SERVICE)
            && !sso_usable
            && has_dep_ci(&cur.dependencies, SSO_SERVICE)
        {
            if !prior.as_ref().is_some_and(|s| {
                !has_dep_ci(&s.dependencies, SSO_SERVICE) && state.owns_current(s, cur)
            }) {
                bail!("核心互联服务仍依赖不可用的 {SSO_SERVICE}，请先核实依赖并运行 repair-micont");
            }
            tgt.dependencies
                .retain(|d| !d.eq_ignore_ascii_case(SSO_SERVICE));
        }
        if cur.same_effective_config(&tgt) {
            state.forget_write(&cur.name);
            continue;
        }
        let mut saved = match prior {
            Some(s) if state.owns_current(&s, cur) => s,
            _ => cur.clone(),
        };
        saved.applied_start_mode = Some(tgt.start_mode);
        saved.applied_dependencies = Some(tgt.dependencies.clone());
        state
            .modified_services
            .retain(|s| !s.name.eq_ignore_ascii_case(&cur.name));
        state
            .conflicts
            .retain(|s| !s.name.eq_ignore_ascii_case(&cur.name));
        state.modified_services.push(saved);
        if restart_services && cur.start_mode == ServiceStartMode::Disabled {
            push_unique_ci(&mut state.started_disabled_services, &cur.name);
        }
        state.write_config(version_dir, cur, &tgt, exec)?;
        save_state(version_dir, &state)?;
        configured.push(tgt.name);
    }
    if configured.is_empty() {
        logs.push("• 局域网互联服务已处于延迟启动与依赖配置（保持原状态不变）".into());
    } else {
        logs.push(format!(
            "✓ 已配置局域网互联服务延迟启动与依赖链: {}",
            configured.join(", ")
        ));
    }
    logs.push(install_guard(version_dir, &mut state, &spec, exec)?);
    if restart_services {
        restart_tracked(version_dir, &mut state, exec, &mut logs)?;
    }
    Ok(logs)
}

fn revert_with_executor(
    version_dir: &Path,
    files_only: bool,
    restart_services: bool,
    exec: &dyn ContinuityExecutor,
) -> Result<Vec<String>> {
    if files_only {
        return Ok(vec![
            "• [--files-only] 跳过系统级局域网互联服务与登录守护计划任务还原".into(),
        ]);
    }

    let mut state = load_state_strict_if_exists(version_dir)?;
    if state.is_empty() {
        return Ok(vec![
            "• 未发现当前目录的局域网互联修复修改记录，跳过还原".into(),
        ]);
    }
    let mut logs = Vec::new();
    remove_guard(version_dir, &mut state, exec, &mut logs)?;
    restore_configs(
        version_dir,
        &mut state,
        false,
        restart_services,
        exec,
        &mut logs,
    )?;

    if restart_services
        && !state
            .conflicts
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(CORE_SERVICE))
        && let Some(core_after) = exec.query_service_config(CORE_SERVICE)?
    {
        if core_after.start_mode == ServiceStartMode::Disabled {
            if has_dep_ci(&state.started_disabled_services, CORE_SERVICE)
                && exec.query_service_runtime_state(CORE_SERVICE)? != ServiceRuntimeState::Stopped
            {
                for &dep in DEPENDENT_SERVICES.iter().rev() {
                    if let Some(cfg) = exec.query_service_config(dep)?
                        && has_dep_ci(&cfg.dependencies, CORE_SERVICE)
                        && exec.query_service_runtime_state(dep)? != ServiceRuntimeState::Stopped
                    {
                        exec.stop_service(dep)?;
                    }
                }
                exec.stop_service(CORE_SERVICE)?;
                logs.push(format!(
                    "✓ 已停止原本为已禁用状态的核心服务: {CORE_SERVICE}"
                ));
            }
            state.pending_restart_services.clear();
        } else {
            restart_tracked(version_dir, &mut state, exec, &mut logs)?;
        }
        state
            .started_disabled_services
            .retain(|s| !s.eq_ignore_ascii_case(CORE_SERVICE));
        save_state(version_dir, &state)?;
    }
    Ok(logs)
}

/// 在首次停服前持久化核心和关联服务的启动意图。任何步骤失败均保留整组供重试。
fn restart_tracked(
    version_dir: &Path,
    state: &mut ContinuityFixState,
    exec: &dyn ContinuityExecutor,
    logs: &mut Vec<String>,
) -> Result<()> {
    let sso_usable = service_is_usable(exec, SSO_SERVICE)?;
    let mut deps = Vec::new();
    let mut planned = vec![CORE_SERVICE.to_string()];
    for &dep in DEPENDENT_SERVICES {
        if state
            .conflicts
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(dep))
        {
            continue;
        }
        let Some(cfg) = exec.query_service_config(dep)? else {
            if has_dep_ci(&state.pending_restart_services, dep) {
                bail!("待重启的关联服务 {dep} 暂不可用，已保留重试记录");
            }
            continue;
        };
        if cfg.start_mode == ServiceStartMode::Disabled {
            continue;
        }
        if matches!(
            cfg.start_mode,
            ServiceStartMode::Auto | ServiceStartMode::DelayedAuto
        ) || has_dep_ci(&state.pending_restart_services, dep)
            || exec.query_service_runtime_state(dep)? != ServiceRuntimeState::Stopped
        {
            deps.push(dep);
            planned.push(dep.to_string());
        }
    }
    state.pending_restart_services = planned;
    save_state(version_dir, state)?;
    let restarted =
        restart_service_chain(sso_usable, &deps, &state.pending_restart_services, exec)?;
    for name in &state.pending_restart_services {
        if exec.query_service_runtime_state(name)? != ServiceRuntimeState::Running {
            bail!("服务 {name} 尚未恢复运行，已保留重试记录");
        }
    }
    state.pending_restart_services.clear();
    save_state(version_dir, state)?;
    logs.push(format!(
        "✓ 已按依赖顺序重启互联服务: {}",
        restarted.join(" → ")
    ));
    Ok(())
}

fn restart_service_chain(
    sso_usable: bool,
    non_disabled_dependents: &[&str],
    must_restart_deps: &[String],
    exec: &dyn ContinuityExecutor,
) -> Result<Vec<String>> {
    // 无法确认依赖可用时，不能先停止仍在工作的进程。
    for name in std::iter::once(CORE_SERVICE).chain(non_disabled_dependents.iter().copied()) {
        let Some(cfg) = exec.query_service_config(name)? else {
            bail!("服务 {name} 暂不可用，已中止重启");
        };
        if cfg.start_mode == ServiceStartMode::Disabled {
            bail!("服务 {name} 已禁用，已中止重启");
        }
        for dep in &cfg.dependencies {
            if !service_is_usable(exec, dep)? {
                bail!("服务 {name} 的依赖 {dep} 缺失、待删或已禁用，已在停服前中止");
            }
        }
    }

    let mut restarted = Vec::new();

    if sso_usable
        && let Some(sso) = exec.query_service_config(SSO_SERVICE)?
        && sso.start_mode != ServiceStartMode::Disabled
        && exec.query_service_runtime_state(SSO_SERVICE)? != ServiceRuntimeState::Running
    {
        exec.start_service(SSO_SERVICE)?;
        exec.sleep(Duration::from_secs(2));
        restarted.push(SSO_SERVICE.to_string());
    }

    let mut target_deps = Vec::new();
    for &dep in non_disabled_dependents {
        if let Some(cfg) = exec.query_service_config(dep)?
            && cfg.start_mode != ServiceStartMode::Disabled
        {
            let rt = exec.query_service_runtime_state(dep)?;
            let was_active = matches!(
                rt,
                ServiceRuntimeState::Running
                    | ServiceRuntimeState::StartPending
                    | ServiceRuntimeState::StopPending
            );
            let is_auto = matches!(
                cfg.start_mode,
                ServiceStartMode::Auto | ServiceStartMode::DelayedAuto
            );
            let was_pending = has_dep_ci(must_restart_deps, dep);
            if was_active || is_auto || was_pending {
                target_deps.push((dep, was_active, was_pending));
            }
        }
    }

    for &(dep, was_active, _) in target_deps.iter().rev() {
        if was_active {
            exec.stop_service(dep)?;
        }
    }
    if exec.query_service_runtime_state(CORE_SERVICE)? != ServiceRuntimeState::Stopped {
        exec.stop_service(CORE_SERVICE)?;
        exec.sleep(Duration::from_secs(1));
    }

    exec.start_service(CORE_SERVICE)?;
    restarted.push(CORE_SERVICE.to_string());

    if !target_deps.is_empty() {
        exec.sleep(Duration::from_secs(2));
        for &(dep, _, _) in &target_deps {
            exec.start_service(dep)?;
            restarted.push(dep.to_string());
        }
    }

    Ok(restarted)
}

// ── 登录自愈守护任务脚本与 XML 生成 ─────────────────────────────

/// 生成供登录触发计划任务内联 `-EncodedCommand` 执行的 PowerShell 守护脚本。
///
/// 不在磁盘落地外部 `.ps1` 文件，通过 `Global\BetterMiPC_ContinuityLogonGuard` 互斥锁防止并发重入；
/// 严格仅按当前进程 PID 扫描日志（从不回退到旧进程历史日志），并在 2 秒延迟后二次复核状态。
pub fn build_logon_guard_script() -> String {
    format!(
        r#"$ErrorActionPreference = 'Stop'
function Test-ServiceReady([string]$Name) {{
    if ($Name -notmatch '^[a-zA-Z0-9_.-]+$') {{ return $false }}
    $key = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if ($key.Start -notin @(2,3) -or $key.DeleteFlag -or $key.DependOnGroup) {{ return $false }}
    $null = Get-Service -Name $Name
    foreach ($dep in $key.DependOnService) {{
        if ($dep -notmatch '^[a-zA-Z0-9_.-]+$') {{ return $false }}
        $cfg = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$dep"
        if ($cfg.Start -notin @(2,3) -or $cfg.DeleteFlag) {{ return $false }}
        $null = Get-Service -Name $dep
    }}
    return $true
}}

function Test-MiContLogStuck {{
    param(
        [string]$LogDir,
        [int]$ProcId,
        [long]$MaxBytes,
        [DateTime]$MinWriteTime
    )
    if ($ProcId -le 0 -or $MinWriteTime -eq [DateTime]::MinValue -or -not (Test-Path -LiteralPath $LogDir)) {{ return $false }}
    $pidTag = ('_{{0:D6}}_' -f $ProcId)
    $files = @(Get-ChildItem -LiteralPath $LogDir -Filter "micont_service_micont_*$pidTag*.log" -File |
        Where-Object {{ $_.CreationTime -ge $MinWriteTime -and $_.LastWriteTime -ge $MinWriteTime -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }} |
        Sort-Object Name)
    if ($files.Count -eq 0) {{ return $false }}
    $stuck = $false
    $loggedIn = $false
    $explicitLogout = $false
    foreach ($f in $files) {{
        $MaxBytes -= $f.Length
        if ($MaxBytes -lt 0) {{ return $false }}
        $fs = $null
        $sr = $null
        try {{
            $fs = [System.IO.File]::Open($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
            while ($null -ne ($line = $sr.ReadLine())) {{
                if ($line.Contains('MiAccountBase::OnAccountLogin')) {{
                    $loggedIn = $true
                    $stuck = $false
                    $explicitLogout = $false
                }} elseif ($line.Contains('MiAccountBase::OnAccountLogout')) {{
                    $loggedIn = $false
                    $explicitLogout = $true
                }} elseif ($line.Contains('SetAdvertisingConfig')) {{
                    $idx = $line.IndexOf('set account_id=')
                    if ($idx -ge 0) {{
                        $val = ($line.Substring($idx + 15).Trim() -split '[\s,;\]\)]')[0]
                        if ($val -match '^0+$') {{
                            $stuck = $true
                            $loggedIn = $false
                        }} elseif ($val.Length -gt 0) {{
                            $loggedIn = $true
                            $stuck = $false
                            $explicitLogout = $false
                        }}
                    }}
                }} elseif (($line.Contains('RefreshAccountRegion') -and $line.Contains('get account region timeout')) -or ($line.Contains('UserInfo::GetRegionCode') -and $line.Contains('can not get user token')) -or $line.Contains('this_account_id=[0000')) {{
                    $stuck = $true
                }}
            }}
        }} finally {{
            if ($null -ne $sr) {{ $sr.Dispose() }}
            if ($null -ne $fs) {{ $fs.Dispose() }}
        }}
    }}
    return ($stuck -and -not $loggedIn -and -not $explicitLogout)
}}

$created = $false
$mtx = New-Object System.Threading.Mutex($false, '{LOGON_GUARD_MUTEX}', [ref]$created)
$acquired = $false
try {{
    try {{
        $acquired = $mtx.WaitOne(0)
    }} catch [System.Threading.AbandonedMutexException] {{
        $acquired = $true
    }}
    if (-not $acquired) {{ return }}

    $svc = Get-CimInstance Win32_Service -Filter "Name='{CORE_SERVICE}'"
    if ($null -eq $svc -or $svc.StartMode -eq 'Disabled') {{ return }}

    for ($i = 0; $i -lt 10 -and (($svc.State -replace '\s', '') -match '^(StartPending|StopPending)$'); $i++) {{
        Start-Sleep -Seconds 1
        $svc = Get-CimInstance Win32_Service -Filter "Name='{CORE_SERVICE}'"
        if ($null -eq $svc -or $svc.StartMode -eq 'Disabled') {{ return }}
    }}

    if ($svc.State -notin @('Stopped','Running') -or -not (Test-ServiceReady '{CORE_SERVICE}')) {{ return }}
    $sso = Get-CimInstance Win32_Service -Filter "Name='{SSO_SERVICE}'"
    if ($null -ne $sso -and $sso.StartMode -ne 'Disabled' -and $sso.State -ne 'Running') {{
        if (-not (Test-ServiceReady '{SSO_SERVICE}')) {{ return }}
        Start-Service -Name '{SSO_SERVICE}'
        Start-Sleep -Seconds 3
        $svc = Get-CimInstance Win32_Service -Filter "Name='{CORE_SERVICE}'"
        if ($null -eq $svc -or $svc.StartMode -eq 'Disabled') {{ return }}
    }}

    $wasRunning = (($svc.State -replace '\s', '') -eq 'Running')
    $initialPid = [int]$svc.ProcessId
    $needAction = -not $wasRunning

    if ($wasRunning -and $initialPid -gt 0) {{
        $procStart = (Get-Process -Id $initialPid).StartTime
        if ($null -eq $procStart) {{ return }}
        $needAction = Test-MiContLogStuck -LogDir '{LYRA_LOG_DIR}' -ProcId $initialPid -MaxBytes {MAX_LOG_SCAN_BYTES}L -MinWriteTime $procStart
    }}

    if (-not $needAction) {{ return }}

    Start-Sleep -Seconds 2
    $svcNow = Get-CimInstance Win32_Service -Filter "Name='{CORE_SERVICE}'"
    if ($null -eq $svcNow -or $svcNow.StartMode -eq 'Disabled' -or $svcNow.State -notin @('Stopped','Running')) {{ return }}
    $nowRunning = (($svcNow.State -replace '\s', '') -eq 'Running')
    if ($wasRunning) {{
        if ($nowRunning) {{
            $nowPid = [int]$svcNow.ProcessId
            if ($nowPid -ne $initialPid) {{ return }}
            $nowStart = (Get-Process -Id $nowPid).StartTime
            if ($nowStart -ne $procStart) {{ return }}
            if (-not (Test-MiContLogStuck -LogDir '{LYRA_LOG_DIR}' -ProcId $nowPid -MaxBytes {MAX_LOG_SCAN_BYTES}L -MinWriteTime $nowStart)) {{
                return
            }}
        }} else {{
            $wasRunning = $false
        }}
    }} elseif ($nowRunning) {{
        return
    }}

    $deps = @()
    foreach ($dName in @('dist_service', 'DistributedService', 'handoff_service')) {{
        $dSvc = Get-CimInstance Win32_Service -Filter "Name='$dName'"
        if ($null -ne $dSvc -and $dSvc.StartMode -ne 'Disabled') {{
            if (($wasRunning -and $dSvc.State -eq 'Running') -or (-not $wasRunning -and $dSvc.StartMode -eq 'Auto')) {{
                if (-not (Test-ServiceReady $dName)) {{ return }}
                $deps += $dName
            }}
        }}
    }}

    if (-not (Test-ServiceReady '{CORE_SERVICE}')) {{ return }}
    if ($wasRunning) {{
        $last = Get-CimInstance Win32_Service -Filter "Name='{CORE_SERVICE}'"
        if ($last.ProcessId -ne $initialPid -or (Get-Process -Id $initialPid).StartTime -ne $procStart) {{ return }}
    }}
    try {{
        if ($wasRunning) {{
            for ($i = $deps.Count - 1; $i -ge 0; $i--) {{
                Stop-Service -Name $deps[$i]
            }}
            Stop-Service -Name '{CORE_SERVICE}'
        }}
        Start-Service -Name '{CORE_SERVICE}'
    }} finally {{
        if ((Test-ServiceReady '{CORE_SERVICE}') -and (Get-Service -Name '{CORE_SERVICE}').Status -eq 'Stopped') {{
            Start-Service -Name '{CORE_SERVICE}'
        }}
        if ((Get-Service -Name '{CORE_SERVICE}').Status -eq 'Running') {{
            foreach ($dName in $deps) {{
                try {{
                    if (Test-ServiceReady $dName) {{ Start-Service -Name $dName }}
                }} catch {{ Write-Warning "Unable to resume $dName" }}
            }}
        }}
    }}
}} finally {{
    if ($acquired) {{
        try {{ $mtx.ReleaseMutex() }} catch {{}}
    }}
    if ($null -ne $mtx) {{ $mtx.Dispose() }}
}}"#
    )
}

fn build_logon_task_xml(powershell_exe: &Path, task_uri: &str, description: &str) -> String {
    let encoded_cmd = encode_powershell_encoded_command(&build_logon_guard_script());
    let command = escape_xml_text(&powershell_exe.to_string_lossy());
    let uri = escape_xml_text(task_uri);
    let desc = escape_xml_text(description);
    let arguments = escape_xml_text(&format!(
        "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {encoded_cmd}"
    ));

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
  <RegistrationInfo>\r\n\
    <Description>{desc}</Description>\r\n\
    <URI>{uri}</URI>\r\n\
  </RegistrationInfo>\r\n\
  <Triggers>\r\n\
    <LogonTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
      <Delay>{LOGON_TASK_DELAY}</Delay>\r\n\
    </LogonTrigger>\r\n\
  </Triggers>\r\n\
  <Principals>\r\n\
    <Principal id=\"Author\">\r\n\
      <UserId>S-1-5-18</UserId>\r\n\
      <RunLevel>HighestAvailable</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <AllowHardTerminate>true</AllowHardTerminate>\r\n\
    <StartWhenAvailable>false</StartWhenAvailable>\r\n\
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n\
    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
    <Enabled>true</Enabled>\r\n\
    <Hidden>false</Hidden>\r\n\
    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n\
    <WakeToRun>false</WakeToRun>\r\n\
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>\r\n\
    <Priority>7</Priority>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>{command}</Command>\r\n\
      <Arguments>{arguments}</Arguments>\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>"
    )
}

fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn encode_utf16le_with_bom(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + text.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn encode_powershell_encoded_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    encode_base64(&bytes)
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

// ── 只读开机/锁屏账号状态日志诊断 ─────────────────────────────────

#[derive(Debug, Default)]
struct LogAuthScanState {
    saw_stuck_signal: bool,
    logged_in: bool,
    explicit_logout: bool,
}

impl LogAuthScanState {
    fn feed_line(&mut self, line: &str) {
        if line.contains("MiAccountBase::OnAccountLogin") {
            self.logged_in = true;
            self.saw_stuck_signal = false;
            self.explicit_logout = false;
            return;
        }
        if line.contains("MiAccountBase::OnAccountLogout") {
            self.logged_in = false;
            self.explicit_logout = true;
            return;
        }
        if line.contains("SetAdvertisingConfig") {
            if let Some(val) = extract_account_id_value(line) {
                if val.bytes().all(|b| b == b'0') {
                    self.saw_stuck_signal = true;
                    self.logged_in = false;
                } else {
                    self.logged_in = true;
                    self.saw_stuck_signal = false;
                    self.explicit_logout = false;
                }
            }
            return;
        }
        if (line.contains("RefreshAccountRegion") && line.contains("get account region timeout"))
            || (line.contains("UserInfo::GetRegionCode") && line.contains("can not get user token"))
            || line.contains("this_account_id=[0000")
        {
            self.saw_stuck_signal = true;
        }
    }

    fn is_stuck(&self) -> bool {
        self.saw_stuck_signal && !self.logged_in && !self.explicit_logout
    }
}

fn extract_account_id_value(line: &str) -> Option<&str> {
    let rest = line.split_once("set account_id=")?.1.trim_start();
    let val = rest
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ']' | ')'))
        .next()
        .unwrap_or("")
        .trim();
    (!val.is_empty()).then_some(val)
}

/// 用 Windows 的 100ns 文件时间比较，避免秒级精度把复用同一 PID 的旧日志纳入诊断。
#[cfg(windows)]
fn process_start_time(pid: u32) -> Option<SystemTime> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: 只查询创建时间，四个输出指针在调用期间有效，句柄只在成功打开后关闭一次。
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
    }
    let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    let delta = ticks.checked_sub(116_444_736_000_000_000)?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_nanos(delta.checked_mul(100)?))
}

#[cfg(not(windows))]
fn process_start_time(_pid: u32) -> Option<SystemTime> {
    None
}

fn detect_latest_boot_race(exec: &dyn ContinuityExecutor) -> Option<bool> {
    let identity = || {
        if exec.query_service_runtime_state(CORE_SERVICE).ok()? != ServiceRuntimeState::Running {
            return None;
        }
        let pid = exec.query_running_pid(CORE_SERVICE)?;
        Some((pid, process_start_time(pid)?))
    };
    let (pid, started) = identity()?;
    let pid_tag = format!("_{pid:06}_");
    let mut target_files = Vec::new();
    for entry in fs::read_dir(LYRA_LOG_DIR).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("micont_service_micont_")
            || !name.ends_with(".log")
            || !name.contains(&pid_tag)
        {
            continue;
        }
        let meta = entry.metadata().ok()?;
        if meta.is_file() && meta.created().ok()? >= started && meta.modified().ok()? >= started {
            target_files.push(entry.path());
        }
    }
    if target_files.is_empty() {
        return None;
    }
    target_files.sort();
    let mut state = LogAuthScanState::default();
    let mut remaining = MAX_LOG_SCAN_BYTES;
    for path in target_files {
        let file = fs::File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        if meta.created().ok()? < started || meta.len() > remaining {
            return None;
        }
        scan_reader_into_state(
            BufReader::new(file.take(remaining + 1)),
            &mut state,
            &mut remaining,
        )?;
    }
    (identity()? == (pid, started)).then(|| state.is_stuck())
}

fn scan_reader_into_state<R: BufRead>(
    mut reader: R,
    state: &mut LogAuthScanState,
    remaining: &mut u64,
) -> Option<()> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).ok()?;
        if n == 0 {
            return Some(());
        }
        *remaining = remaining.checked_sub(n as u64)?;
        state.feed_line(&String::from_utf8_lossy(&buf));
    }
}

#[cfg(test)]
fn detect_boot_race_in_reader<R: BufRead>(reader: R) -> bool {
    let mut state = LogAuthScanState::default();
    let mut remaining = MAX_LOG_SCAN_BYTES;
    scan_reader_into_state(reader, &mut state, &mut remaining).is_some() && state.is_stuck()
}

#[cfg(test)]
mod tests {
    include!("continuity_cases.rs");
    use super::*;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Default)]
    struct SimContinuityEnv {
        services: BTreeMap<String, (SavedServiceConfig, ServiceRuntimeState)>,
        tasks: BTreeMap<String, Vec<u8>>,
        fail_delete_tasks: BTreeSet<String>,
        fail_create_count: usize,
        fail_configure_services: BTreeSet<String>,
        fail_stop_services: BTreeSet<String>,
        restarted_log: Vec<String>,
        stop_log: Vec<String>,
    }

    struct SimContinuityExecutor {
        env: RefCell<SimContinuityEnv>,
    }

    impl SimContinuityExecutor {
        fn with_full_default() -> Self {
            let mut env = SimContinuityEnv::default();
            for (name, start, rt) in [
                (
                    SSO_SERVICE,
                    ServiceStartMode::Auto,
                    ServiceRuntimeState::Running,
                ),
                (
                    CORE_SERVICE,
                    ServiceStartMode::Auto,
                    ServiceRuntimeState::Running,
                ),
                (
                    "dist_service",
                    ServiceStartMode::Auto,
                    ServiceRuntimeState::Stopped,
                ),
                (
                    "DistributedService",
                    ServiceStartMode::Auto,
                    ServiceRuntimeState::Running,
                ),
                (
                    "handoff_service",
                    ServiceStartMode::Auto,
                    ServiceRuntimeState::Running,
                ),
            ] {
                env.services.insert(
                    name.to_string(),
                    (
                        SavedServiceConfig {
                            name: name.to_string(),
                            start_mode: start,
                            dependencies: vec![],
                            applied_start_mode: None,
                            applied_dependencies: None,
                        },
                        rt,
                    ),
                );
            }
            Self {
                env: RefCell::new(env),
            }
        }
    }

    impl ContinuityExecutor for SimContinuityExecutor {
        fn query_service_config(&self, name: &str) -> Result<Option<SavedServiceConfig>> {
            Ok(self.env.borrow().services.get(name).map(|(c, _)| c.clone()))
        }

        fn query_service_runtime_state(&self, name: &str) -> Result<ServiceRuntimeState> {
            Ok(self
                .env
                .borrow()
                .services
                .get(name)
                .map(|(_, rt)| *rt)
                .unwrap_or(ServiceRuntimeState::Stopped))
        }

        fn configure_service(&self, cfg: &SavedServiceConfig) -> Result<()> {
            let mut env = self.env.borrow_mut();
            if env.fail_configure_services.contains(&cfg.name) {
                bail!("simulated configure failure for {}", cfg.name);
            }
            if let Some(entry) = env.services.get_mut(&cfg.name) {
                entry.0 = SavedServiceConfig {
                    name: cfg.name.clone(),
                    start_mode: cfg.start_mode,
                    dependencies: cfg.dependencies.clone(),
                    applied_start_mode: None,
                    applied_dependencies: None,
                };
            }
            Ok(())
        }

        fn stop_service(&self, name: &str) -> Result<()> {
            let mut env = self.env.borrow_mut();
            if env.fail_stop_services.contains(name) {
                bail!("simulated stop failure for {name}");
            }
            env.stop_log.push(name.to_string());
            if let Some(entry) = env.services.get_mut(name) {
                entry.1 = ServiceRuntimeState::Stopped;
            }
            Ok(())
        }

        fn start_service(&self, name: &str) -> Result<()> {
            let mut env = self.env.borrow_mut();
            if let Some(entry) = env.services.get_mut(name) {
                if entry.1 == ServiceRuntimeState::StopPending {
                    bail!("cannot start {name} while STOP_PENDING");
                }
                if entry.0.start_mode == ServiceStartMode::Disabled {
                    bail!("cannot start disabled service {name}");
                }
                entry.1 = ServiceRuntimeState::Running;
                env.restarted_log.push(name.to_string());
            }
            Ok(())
        }

        fn query_task_exists(&self, task_name: &str) -> Result<bool> {
            Ok(self.env.borrow().tasks.contains_key(task_name))
        }

        fn task_definition(&self, task_name: &str) -> Result<Option<String>> {
            match self.env.borrow().tasks.get(task_name) {
                Some(bytes) => services::decode_utf16_bom(bytes),
                None => Ok(None),
            }
        }

        fn create_task_from_xml(
            &self,
            _vault_root: &Path,
            task_name: &str,
            xml_bytes: &[u8],
        ) -> Result<()> {
            services::validate_task_xml_bytes(xml_bytes, Some(task_name))?;
            let mut env = self.env.borrow_mut();
            if env.fail_create_count > 0 {
                env.fail_create_count -= 1;
                bail!("simulated task registration failure");
            }
            if env.tasks.contains_key(task_name) {
                bail!("simulated task already exists");
            }
            env.tasks.insert(task_name.to_string(), xml_bytes.to_vec());
            Ok(())
        }

        fn delete_task(&self, task_name: &str, expected_xml: &str) -> Result<bool> {
            if self.task_definition(task_name)?.as_deref() != Some(expected_xml) {
                bail!("simulated task changed before deletion");
            }
            let mut env = self.env.borrow_mut();
            if env.fail_delete_tasks.contains(task_name) {
                bail!("simulated delete failure");
            }
            Ok(env.tasks.remove(task_name).is_some())
        }

        fn query_running_pid(&self, _name: &str) -> Option<u32> {
            None
        }

        fn powershell_path(&self) -> Result<PathBuf> {
            Ok(PathBuf::from(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ))
        }

        fn sleep(&self, _dur: Duration) {}
    }

    fn temp_version_dir(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "bettermipc_continuity_test_{}_{}",
            tag,
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let ver = root.join("6.0.0.39");
        fs::create_dir_all(&ver).unwrap();
        ver
    }

    #[test]
    fn test_apply_idempotent_coexistence_and_full_revert() {
        let ver = temp_version_dir("apply_revert");
        let exec = SimContinuityExecutor::with_full_default();

        // 模拟 B1 已禁用 dist_service，应被跳过且保持 Disabled 不被复活
        exec.env
            .borrow_mut()
            .services
            .get_mut("dist_service")
            .unwrap()
            .0
            .start_mode = ServiceStartMode::Disabled;

        let logs = apply_with_executor(&ver, true, false, true, &exec).unwrap();
        assert!(logs.iter().any(|l| l.contains("已配置局域网互联服务")));
        assert!(
            logs.iter()
                .any(|l| l.contains("已注册登录自检守护计划任务"))
        );

        let env = exec.env.borrow();
        let core = &env.services[CORE_SERVICE].0;
        assert_eq!(core.start_mode, ServiceStartMode::DelayedAuto);
        assert_eq!(core.dependencies, vec![SSO_SERVICE]);
        assert_eq!(
            env.services["dist_service"].0.start_mode,
            ServiceStartMode::Disabled
        );
        assert_eq!(
            env.services["DistributedService"].0.dependencies,
            vec![CORE_SERVICE]
        );
        assert!(env.tasks.contains_key(LOGON_TASK_NAME));
        assert!(!env.restarted_log.contains(&"dist_service".to_string()));
        drop(env);

        // 幂等二次执行
        let logs2 = apply_with_executor(&ver, true, false, false, &exec).unwrap();
        assert!(logs2.iter().any(|l| l.contains("已处于延迟启动与依赖配置")));
        assert!(
            logs2
                .iter()
                .any(|l| l.contains("已刷新登录自检守护计划任务"))
        );

        // 切回关闭态 (enable = false) 自动精确还原
        let revert_logs = apply_with_executor(&ver, false, false, true, &exec).unwrap();
        assert!(
            revert_logs
                .iter()
                .any(|l| l.contains("已移除登录自检守护计划任务"))
        );
        assert!(
            revert_logs
                .iter()
                .any(|l| l.contains("已还原局域网互联服务原始配置"))
        );

        let env = exec.env.borrow();
        assert_eq!(
            env.services[CORE_SERVICE].0.start_mode,
            ServiceStartMode::Auto
        );
        assert!(env.services[CORE_SERVICE].0.dependencies.is_empty());
        assert_eq!(
            env.services["dist_service"].0.start_mode,
            ServiceStartMode::Disabled
        );
        assert!(!env.tasks.contains_key(LOGON_TASK_NAME));
        assert!(load_state(&ver).is_empty());

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_disabled_core_service_is_still_repaired_while_disabled_dependent_is_skipped() {
        let ver = temp_version_dir("disabled_core");
        let exec = SimContinuityExecutor::with_full_default();
        {
            let mut env = exec.env.borrow_mut();
            env.services.get_mut(CORE_SERVICE).unwrap().0.start_mode = ServiceStartMode::Disabled;
            env.services.get_mut("dist_service").unwrap().0.start_mode = ServiceStartMode::Disabled;
        }
        let planned = plan_target_configs(
            &[
                exec.query_service_config(CORE_SERVICE).unwrap().unwrap(),
                exec.query_service_config("dist_service").unwrap().unwrap(),
            ],
            true,
        );
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].name, CORE_SERVICE);
        assert_eq!(planned[0].start_mode, ServiceStartMode::DelayedAuto);

        apply_with_executor(&ver, true, false, false, &exec).unwrap();
        let env = exec.env.borrow();
        assert_eq!(
            env.services[CORE_SERVICE].0.start_mode,
            ServiceStartMode::DelayedAuto
        );
        assert_eq!(env.services[CORE_SERVICE].0.dependencies, vec![SSO_SERVICE]);
        assert_eq!(
            env.services["dist_service"].0.start_mode,
            ServiceStartMode::Disabled
        );
        drop(env);

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_preconfigured_unowned_service_preserved_on_revert() {
        let ver = temp_version_dir("unowned_svc");
        let exec = SimContinuityExecutor::with_full_default();

        // 模拟运行 BetterMiPC 前外部已预先配置好 micont_service，BetterMiPC 仅管理守护任务
        {
            let mut env = exec.env.borrow_mut();
            let core = &mut env.services.get_mut(CORE_SERVICE).unwrap().0;
            core.start_mode = ServiceStartMode::DelayedAuto;
            core.dependencies = vec![SSO_SERVICE.to_string()];
            for dep in ["dist_service", "DistributedService", "handoff_service"] {
                let d = &mut env.services.get_mut(dep).unwrap().0;
                d.start_mode = ServiceStartMode::DelayedAuto;
                d.dependencies = vec![CORE_SERVICE.to_string()];
            }
        }

        apply_with_executor(&ver, true, false, false, &exec).unwrap();
        let saved = load_state(&ver);
        assert!(saved.modified_services.is_empty());
        assert!(saved.logon_task_installed);

        // 还原 BetterMiPC 时，只移除 BetterMiPC 自己的任务，不动原本就已配置好的服务
        revert_with_executor(&ver, false, false, &exec).unwrap();
        let env = exec.env.borrow();
        assert!(!env.tasks.contains_key(LOGON_TASK_NAME));
        assert_eq!(
            env.services[CORE_SERVICE].0.start_mode,
            ServiceStartMode::DelayedAuto
        );
        assert_eq!(env.services[CORE_SERVICE].0.dependencies, vec![SSO_SERVICE]);

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn review_b1_after_continuity_must_stay_disabled() {
        let ver = temp_version_dir("review_late_b1");
        let exec = SimContinuityExecutor::with_full_default();
        apply_with_executor(&ver, true, false, false, &exec).unwrap();

        // 模拟应用互联后又被 B1/用户禁用了关联协同服务
        for name in DEPENDENT_SERVICES {
            let mut env = exec.env.borrow_mut();
            let svc = env.services.get_mut(*name).unwrap();
            svc.0.start_mode = ServiceStartMode::Disabled;
            svc.1 = ServiceRuntimeState::Stopped;
        }

        apply_with_executor(&ver, false, false, true, &exec).unwrap();
        let env = exec.env.borrow();
        let actual = &env.services["dist_service"];
        assert_eq!(
            (actual.0.start_mode, actual.1),
            (ServiceStartMode::Disabled, ServiceRuntimeState::Stopped)
        );
        assert!(!env.restarted_log.iter().any(|n| n == "dist_service"));
        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn review_never_require_disabled_sso() {
        let ver = temp_version_dir("review_sso");
        let exec = SimContinuityExecutor::with_full_default();
        {
            let mut env = exec.env.borrow_mut();
            let sso = env.services.get_mut(SSO_SERVICE).unwrap();
            sso.0.start_mode = ServiceStartMode::Disabled;
            sso.1 = ServiceRuntimeState::Stopped;
        }
        apply_with_executor(&ver, true, false, true, &exec).unwrap();
        let env = exec.env.borrow();
        assert_eq!(
            env.services[CORE_SERVICE].0.dependencies,
            Vec::<String>::new()
        );
        assert!(!env.restarted_log.iter().any(|n| n == SSO_SERVICE));
        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn review_must_not_start_disabled_core_on_revert() {
        let ver = temp_version_dir("review_core");
        let exec = SimContinuityExecutor::with_full_default();
        {
            let mut env = exec.env.borrow_mut();
            let core = env.services.get_mut(CORE_SERVICE).unwrap();
            core.0.start_mode = ServiceStartMode::Disabled;
            core.1 = ServiceRuntimeState::Stopped;
        }
        apply_with_executor(&ver, true, false, false, &exec).unwrap();
        exec.env.borrow_mut().restarted_log.clear();

        revert_with_executor(&ver, false, true, &exec).unwrap();
        let env = exec.env.borrow();
        assert_eq!(
            env.services[CORE_SERVICE].0.start_mode,
            ServiceStartMode::Disabled
        );
        assert!(
            !env.restarted_log.iter().any(|n| n == CORE_SERVICE),
            "原为 Disabled 的核心服务还原后绝不可尝试启动: {:?}",
            env.restarted_log
        );
        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn review_stop_pending_must_wait_before_start() {
        let ver = temp_version_dir("review_stop_pending");
        let exec = SimContinuityExecutor::with_full_default();
        {
            let mut env = exec.env.borrow_mut();
            env.services.get_mut(CORE_SERVICE).unwrap().1 = ServiceRuntimeState::StopPending;
        }
        let restarted = restart_service_chain(true, &[], &[], &exec).unwrap();
        assert!(restarted.contains(&CORE_SERVICE.to_string()));
        let env = exec.env.borrow();
        assert!(
            env.stop_log.iter().any(|n| n == CORE_SERVICE),
            "处于 STOP_PENDING 时必须先等待停稳再启动"
        );
        assert_eq!(env.services[CORE_SERVICE].1, ServiceRuntimeState::Running);
        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_files_only_skips_system_changes_and_state_creation() {
        let ver = temp_version_dir("files_only");
        let exec = SimContinuityExecutor::with_full_default();

        let logs = apply_with_executor(&ver, true, true, true, &exec).unwrap();
        assert!(logs[0].contains("--files-only"));
        assert!(!exec.env.borrow().tasks.contains_key(LOGON_TASK_NAME));
        assert!(load_state(&ver).is_empty());

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_xml_base64_and_sc_queryex_parsing() {
        let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let xml = build_logon_task_xml(ps, LOGON_TASK_NAME, "BetterMiPC Guard");
        let bytes = encode_utf16le_with_bom(&xml);
        services::validate_task_xml_bytes(&bytes, Some(LOGON_TASK_NAME)).unwrap();

        let script = build_logon_guard_script();
        assert!(script.contains(LOGON_GUARD_MUTEX));
        assert!(script.contains("Test-MiContLogStuck"));
        assert!(script.contains("MinWriteTime"));
        assert!(script.contains("StartTime"));
        assert!(script.contains("FileShare]::ReadWrite"));
        assert!(script.contains("MiAccountBase::OnAccountLogin"));
        assert!(
            !script.contains("Select-Object -Last 1"),
            "绝不能回退扫描其它旧 PID 日志"
        );

        assert_eq!(
            parse_sc_query_state("        STATE              : 3  STOP_PENDING \r\n"),
            ServiceRuntimeState::StopPending
        );
        assert_eq!(
            parse_sc_query_state("        STATE              : 2  START_PENDING \r\n"),
            ServiceRuntimeState::StartPending
        );
        assert_eq!(
            parse_sc_query_state("        STATE              : 1  STOPPED \r\n"),
            ServiceRuntimeState::Stopped
        );
        assert_eq!(
            parse_sc_query_state("        STATE              : 4  RUNNING \r\n"),
            ServiceRuntimeState::Running
        );

        let sample_queryex = "\
SERVICE_NAME: micont_service \r\n\
        STATE              : 4  RUNNING \r\n\
        PID                : 4321\r\n";
        assert_eq!(parse_sc_queryex_pid(sample_queryex), Some(4321));
        assert_eq!(
            parse_sc_queryex_pid("        PID                : 0\r\n"),
            None
        );
    }

    #[test]
    fn test_detect_boot_race_and_lockscreen_prelogon_stuck_states() {
        let broken_log = "\
01-01 08:00:05.000 E lyra-identity-account: MiAccountImpl::RefreshAccountRegion :108 get account region timeout\n";
        assert!(detect_boot_race_in_reader(broken_log.as_bytes()));

        let healthy_log = "\
01-01 08:01:00.000 I lyra-identity-account: MiAccountBase::OnAccountLogin :50 account login, account_id 12****34\n\
01-01 08:01:01.000 I lyra-adv: AdvertisingConfigImpl::SetAdvertisingConfig :87 set account_id=A1B2\n";
        assert!(!detect_boot_race_in_reader(healthy_log.as_bytes()));

        let recovered_log = format!("{broken_log}{healthy_log}");
        assert!(!detect_boot_race_in_reader(recovered_log.as_bytes()));

        let prelogon_stuck = "\
01-01 08:00:05.000 E lyra-identity-account: MiAccountImpl::RefreshAccountRegion :108 get account region timeout\n\
01-01 08:00:05.001 W lyra-identity-device: UserInfo::GetRegionCode :68 can not get user token\n\
01-01 08:00:05.010 I lyra-adv: AdvertisingConfigImpl::SetAdvertisingConfig :87 set account_id=0000\n\
01-01 08:15:00.000 I lyra-identity-account: RefreshAccountRegion :92 user_base_info={\"region\":\"CN\"}\n\
01-01 09:00:00.000 I lyra-disc: DiscoveryDataNormal::NotifyOnDeviceFound :1357 this_account_id=[0000, 0000, 000000]\n";
        assert!(detect_boot_race_in_reader(prelogon_stuck.as_bytes()));

        let rotated_stuck = "\
01-01 09:00:10.000 I lyra-disc: DiscoveryDataNormal::NotifyOnDeviceFound :1357 this_account_id=[0000, 0000, 000000]\n";
        assert!(detect_boot_race_in_reader(rotated_stuck.as_bytes()));

        let logout_log = "\
01-01 08:01:00.000 I lyra-identity-account: MiAccountBase::OnAccountLogin :50 account login\n\
01-01 08:15:00.000 I lyra-identity-account: MiAccountBase::OnAccountLogout :62 account logout\n\
01-01 08:15:00.100 I lyra-adv: AdvertisingConfigImpl::SetAdvertisingConfig :87 set account_id=0000\n";
        assert!(!detect_boot_race_in_reader(logout_log.as_bytes()));
    }

    #[test]
    fn r2_continuity_state_machine_and_recovery_edge_cases() {
        // 1. Disabled + Stopped 核心服务应用(restart=true)再还原(restart=true)必须回到 Stopped
        let ver1 = temp_version_dir("r2_dis_stop");
        let exec1 = SimContinuityExecutor::with_full_default();
        {
            let mut env = exec1.env.borrow_mut();
            let core = env.services.get_mut(CORE_SERVICE).unwrap();
            core.0.start_mode = ServiceStartMode::Disabled;
            core.1 = ServiceRuntimeState::Stopped;
        }
        apply_with_executor(&ver1, true, false, true, &exec1).unwrap();
        assert_eq!(
            exec1.env.borrow().services[CORE_SERVICE].1,
            ServiceRuntimeState::Running
        );
        revert_with_executor(&ver1, false, true, &exec1).unwrap();
        {
            let env = exec1.env.borrow();
            assert_eq!(
                (
                    env.services[CORE_SERVICE].0.start_mode,
                    env.services[CORE_SERVICE].1
                ),
                (ServiceStartMode::Disabled, ServiceRuntimeState::Stopped)
            );
        }
        let _ = fs::remove_dir_all(ver1.parent().unwrap());

        // 2. 两步写入部分成功后重试，必须保留原始 Auto 与空依赖
        let ver2 = temp_version_dir("r2_half");
        let exec2 = SimContinuityExecutor::with_full_default();
        exec2
            .env
            .borrow_mut()
            .fail_configure_services
            .insert(CORE_SERVICE.to_string());
        assert!(apply_with_executor(&ver2, true, false, false, &exec2).is_err());
        {
            let mut env = exec2.env.borrow_mut();
            env.fail_configure_services.clear();
            let core = &mut env.services.get_mut(CORE_SERVICE).unwrap().0;
            core.start_mode = ServiceStartMode::DelayedAuto;
            core.dependencies.clear();
        }
        apply_with_executor(&ver2, true, false, false, &exec2).unwrap();
        revert_with_executor(&ver2, false, false, &exec2).unwrap();
        {
            let env = exec2.env.borrow();
            assert_eq!(
                env.services[CORE_SERVICE].0.start_mode,
                ServiceStartMode::Auto
            );
            assert!(env.services[CORE_SERVICE].0.dependencies.is_empty());
        }
        let _ = fs::remove_dir_all(ver2.parent().unwrap());

        // 3. 应用后用户禁用 MiService：再次应用必须剥离由工具引入的 MiService 依赖后再重启
        let ver3 = temp_version_dir("r2_disable_sso");
        let exec3 = SimContinuityExecutor::with_full_default();
        apply_with_executor(&ver3, true, false, false, &exec3).unwrap();
        {
            let mut env = exec3.env.borrow_mut();
            let sso = env.services.get_mut(SSO_SERVICE).unwrap();
            sso.0.start_mode = ServiceStartMode::Disabled;
            sso.1 = ServiceRuntimeState::Stopped;
        }
        apply_with_executor(&ver3, true, false, true, &exec3).unwrap();
        assert!(
            !exec3.env.borrow().services[CORE_SERVICE]
                .0
                .dependencies
                .iter()
                .any(|d| d.eq_ignore_ascii_case(SSO_SERVICE))
        );
        let _ = fs::remove_dir_all(ver3.parent().unwrap());

        // 4. 还原时服务暂时缺失 -> 保留记录，恢复存在后重试可还原
        let ver4 = temp_version_dir("r2_missing");
        let exec4 = SimContinuityExecutor::with_full_default();
        apply_with_executor(&ver4, true, false, false, &exec4).unwrap();
        let removed = exec4
            .env
            .borrow_mut()
            .services
            .remove("dist_service")
            .unwrap();
        revert_with_executor(&ver4, false, false, &exec4).unwrap();
        exec4
            .env
            .borrow_mut()
            .services
            .insert("dist_service".into(), removed);
        revert_with_executor(&ver4, false, false, &exec4).unwrap();
        assert_eq!(
            exec4.env.borrow().services["dist_service"].0.start_mode,
            ServiceStartMode::Auto
        );
        let _ = fs::remove_dir_all(ver4.parent().unwrap());

        // 5. 从无本地状态的独立目录执行还原，绝不能误删其它目录注册的全局守护任务
        let ver5a = temp_version_dir("r2_root_a");
        let ver5b = temp_version_dir("r2_root_b");
        let exec5 = SimContinuityExecutor::with_full_default();
        apply_with_executor(&ver5a, true, false, false, &exec5).unwrap();
        revert_with_executor(&ver5b, false, false, &exec5).unwrap();
        assert!(exec5.env.borrow().tasks.contains_key(LOGON_TASK_NAME));
        let _ = fs::remove_dir_all(ver5a.parent().unwrap());
        let _ = fs::remove_dir_all(ver5b.parent().unwrap());

        // 6. 还原时停服核心失败后重试，仍必须恢复此前已被停止的关联服务
        let ver6 = temp_version_dir("r2_retry_stop");
        let exec6 = SimContinuityExecutor::with_full_default();
        apply_with_executor(&ver6, true, false, false, &exec6).unwrap();
        exec6
            .env
            .borrow_mut()
            .fail_stop_services
            .insert(CORE_SERVICE.to_string());
        assert!(revert_with_executor(&ver6, false, true, &exec6).is_err());
        assert_eq!(
            exec6.env.borrow().services["handoff_service"].1,
            ServiceRuntimeState::Stopped
        );
        exec6.env.borrow_mut().fail_stop_services.clear();
        revert_with_executor(&ver6, false, true, &exec6).unwrap();
        assert_eq!(
            exec6.env.borrow().services["handoff_service"].1,
            ServiceRuntimeState::Running
        );
        let _ = fs::remove_dir_all(ver6.parent().unwrap());

        // 7. 旧版状态外部改写保护 + 冲突记录不得报告为「已完成全量还原」
        let ver7 = temp_version_dir("r2_legacy_ext");
        let exec7 = SimContinuityExecutor::with_full_default();
        let legacy = ContinuityFixState {
            modified_services: vec![exec7.env.borrow().services[CORE_SERVICE].0.clone()],
            logon_task_installed: false,
            ..Default::default()
        };
        save_state(&ver7, &legacy).unwrap();
        {
            let mut env = exec7.env.borrow_mut();
            let core = &mut env.services.get_mut(CORE_SERVICE).unwrap().0;
            core.start_mode = ServiceStartMode::Demand;
            core.dependencies = vec!["RpcSs".into()];
        }
        revert_with_executor(&ver7, false, false, &exec7).unwrap();
        assert_eq!(
            exec7.env.borrow().services[CORE_SERVICE].0.start_mode,
            ServiceStartMode::Demand
        );
        fs::create_dir_all(ver7.join("dist/static/js")).unwrap();
        let all_logs = crate::ops::revert_all(Some(&ver7), true, true)
            .unwrap()
            .join("\n");
        assert!(!all_logs.contains("已完成全量还原"));
        let _ = fs::remove_dir_all(ver7.parent().unwrap());
    }

    #[test]
    fn test_detect_status_flags_broken_disabled_sso_dependency() {
        let ver = temp_version_dir("status_broken_sso");
        let exec = SimContinuityExecutor::with_full_default();
        {
            let mut env = exec.env.borrow_mut();
            let core = &mut env.services.get_mut(CORE_SERVICE).unwrap().0;
            core.start_mode = ServiceStartMode::DelayedAuto;
            core.dependencies = vec![SSO_SERVICE.to_string()];
            env.services.get_mut(SSO_SERVICE).unwrap().0.start_mode = ServiceStartMode::Disabled;
            env.tasks.insert(LOGON_TASK_NAME.to_string(), Vec::new());
        }

        let st = detect_status_with_executor(&ver, &exec);
        assert!(!st.service_configured);
        assert!(st.summary.contains("未修复"));
        assert!(st.summary.contains("已禁用") && st.summary.contains(SSO_SERVICE));

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_revert_services_before_reapply_preserves_core_and_reverts_dependents() {
        let ver = temp_version_dir("reapply_preserve_core");
        let exec = SimContinuityExecutor::with_full_default();
        apply_with_executor(&ver, true, false, false, &exec).unwrap();

        let logs = revert_services_before_reapply_with_executor(&ver, &exec).unwrap();
        assert!(logs.iter().any(|l| l.contains("dist_service")));
        assert!(!logs.iter().any(|l| l.contains(CORE_SERVICE)));

        let env = exec.env.borrow();
        assert_eq!(
            env.services[CORE_SERVICE].0.start_mode,
            ServiceStartMode::DelayedAuto
        );
        assert_eq!(env.services[CORE_SERVICE].0.dependencies, vec![SSO_SERVICE]);
        for dep in DEPENDENT_SERVICES {
            assert_eq!(env.services[*dep].0.start_mode, ServiceStartMode::Auto);
            assert!(env.services[*dep].0.dependencies.is_empty());
        }
        drop(env);

        let st = load_state(&ver);
        assert_eq!(st.modified_services.len(), 1);
        assert_eq!(st.modified_services[0].name, CORE_SERVICE);

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }
}
