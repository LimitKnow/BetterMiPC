//! B1 (逻辑禁用) & B2 (物理永久移除) 后台服务、计划任务与冗余组件治理引擎。
//!
//! 核心可靠性与安全设计：
//! 1. **硬编码核心互联白名单**：绝对保护「妙享桌面 / 小米互传 / 跨端剪贴板」及其核心服务与静态导入 DLL。
//! 2. **管理员信任边界**：所有系统工具严格通过 `GetSystemDirectoryW` 解析 `%SystemRoot%\System32\*.exe` 绝对路径执行；
//!    隔离保险箱禁用重解析点并加固仅 SYSTEM/Administrators 可写的受保护 DACL；还原路径禁止穿越与符号链接；
//!    `.reg` 严格校验全部节头仅属于目标服务键，`.xml` 拒绝 DTD/XXE 与编码声明冲突。
//! 3. **分组两阶段门禁**：B2 分组先完成全组查询（区分「确认不存在」与「查询失败」）与备份验证，零副作用通过后才停服/删除；
//!    仅在确认服务与任务已实际删除（非待删/失败）后才移出同组文件。暂跳过无回滚路径的 `pnputil` 驱动包卸载。
//! 4. **写前日志（Write-Ahead Journal）与崩溃对账**：每项变更与还原在执行前落盘原状态与 `PendingOp`；
//!    若进程在命令成功后强退，重启后通过查询系统实态对账决定提交或重试，不重复执行已完成项、不丢弃未完成项。

use crate::config::{ServiceConfig, ServiceMode, is_protected_rel_path, is_protected_service};
use crate::infra::backup;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const STATE_FILE_NAME: &str = "service_prune_state.json";
mod partial_recovery;
mod purge;
pub use partial_recovery::{
    PartialRecoveryAction, PartialRecoveryEntry, PartialVaultRecoveryPlan,
    execute_partial_vault_recovery, inspect_partial_vault_recovery,
};
pub use purge::{PurgePlan, preview_purge};
const IFEO_BASE_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const SERVICES_REG_BASE_KEY: &str = r"SYSTEM\CurrentControlSet\Services";
const IFEO_SILENT_STUB: &str = "systray.exe";

pub const MICONT_SERVICE_NAME: &str = "micont_service";
pub const MICONT_DISPLAY_NAME: &str = "XiaoMi Continuity Service";
pub const MICONT_DEPEND_SERVICE: &str = "MiService";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRecord {
    pub name: String,
    pub orig_start_mode: String,
    pub was_running: bool,
    #[serde(default)]
    pub reg_backup_rel: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    pub name: String,
    #[serde(default)]
    pub xml_backup_rel: Option<String>,
}

/// 写前日志条目（在首次变更系统/文件前落盘，变更完成后提交并清除）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingOp {
    StopService {
        service: ServiceRecord,
    },
    DisableService {
        service: ServiceRecord,
    },
    DeleteService {
        service: ServiceRecord,
    },
    DisableTask {
        task: TaskRecord,
    },
    DeleteTask {
        task: TaskRecord,
    },
    SetIfeo {
        exe: String,
    },
    RenamePlugin {
        rel_path: String,
    },
    MoveToVault {
        rel_path: String,
        is_old_version: bool,
    },
    RevertServiceStart {
        service: ServiceRecord,
    },
    RevertServiceConfig {
        service: ServiceRecord,
    },
    RevertServiceImport {
        service: ServiceRecord,
    },
    RevertTaskEnable {
        task: TaskRecord,
    },
    RevertTaskCreate {
        task: TaskRecord,
    },
    RevertIfeo {
        exe: String,
    },
    RevertPluginRename {
        rel_path: String,
    },
    RevertVaultRestore {
        rel_path: String,
        is_old_version: bool,
    },
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicePruneState {
    /// 产生版本文件/插件修改记录的版本目录名（如 `6.0.0.39`），用于阻断跨版本恢复覆盖新版文件
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    /// B1 禁用的服务 -> 原始启动类型（auto / demand / delayed-auto 等）
    pub disabled_services: BTreeMap<String, String>,
    /// B2 删除前已导出并校验 .reg 备份的服务名列表
    pub deleted_services: Vec<String>,
    /// 注册表已还原，SCM 尚未加载。重启并核验启动类型、运行状态后才结束恢复。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub awaiting_reboot: Vec<String>,
    /// 变更前原为运行态且被本工具停止的服务（回滚时重启恢复）
    #[serde(default)]
    pub stopped_services: Vec<String>,
    /// 服务原始运行态与备份引用元数据（供崩溃对账与完整回滚）
    #[serde(default)]
    pub service_records: BTreeMap<String, ServiceRecord>,
    /// B1 禁用的计划任务
    pub disabled_tasks: Vec<String>,
    /// B2 删除前已导出并校验 .xml 备份的计划任务
    pub deleted_tasks: Vec<String>,
    /// B2 删除前的任务 XML 摘要，覆盖删除、还原及两侧的写前日志。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub task_xml_sha256: BTreeMap<String, String>,
    /// B1 设置的 IFEO 进程拦截名
    pub ifeo_blocked_exes: Vec<String>,
    /// B1 覆盖前原本存在的自定义 IFEO Debugger 值（还原时原样恢复）
    #[serde(default)]
    pub orig_ifeo_debuggers: BTreeMap<String, String>,
    /// B1 重命名为 `.disabled` 的相对路径
    pub renamed_disabled_files: Vec<String>,
    /// B2 移入隔离保险箱的相对路径（相对 version_dir）
    pub vaulted_version_paths: Vec<String>,
    /// B2 移入隔离保险箱的旧版本目录名（相对 install_root）
    pub vaulted_old_versions: Vec<String>,
    /// 用户主动清空保险箱后已不可从本地恢复的历史版本文件列表
    #[serde(default)]
    pub purged_version_paths: Vec<String>,
    /// 用户主动清空保险箱后已不可从本地恢复的历史旧版本目录列表
    #[serde(default)]
    pub purged_old_versions: Vec<String>,
    /// 未提交的写前操作日志（进程异常中断后通过查询系统实态自动对账）
    #[serde(default)]
    pub pending_ops: Vec<PendingOp>,
    /// 已确认清空，但尚未确认完全删除的单项备份。禁止恢复残缺目录。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_purge: Option<(bool, String)>,
}

impl ServicePruneState {
    pub fn is_empty(&self) -> bool {
        self.disabled_services.is_empty()
            && self.deleted_services.is_empty()
            && self.awaiting_reboot.is_empty()
            && self.stopped_services.is_empty()
            && self.disabled_tasks.is_empty()
            && self.deleted_tasks.is_empty()
            && self.ifeo_blocked_exes.is_empty()
            && self.renamed_disabled_files.is_empty()
            && self.vaulted_version_paths.is_empty()
            && self.vaulted_old_versions.is_empty()
            && self.pending_ops.is_empty()
            && self.pending_purge.is_none()
    }

    pub fn has_purged_history(&self) -> bool {
        !self.purged_version_paths.is_empty() || !self.purged_old_versions.is_empty()
    }

    pub fn has_any_persisted_data(&self) -> bool {
        !self.is_empty() || self.has_purged_history()
    }

    pub fn total_items(&self) -> usize {
        self.disabled_services.len()
            + self.deleted_services.len()
            + self.awaiting_reboot.len()
            + self.stopped_services.len()
            + self.disabled_tasks.len()
            + self.deleted_tasks.len()
            + self.ifeo_blocked_exes.len()
            + self.renamed_disabled_files.len()
            + self.vaulted_version_paths.len()
            + self.vaulted_old_versions.len()
            + self.pending_ops.len()
    }

    pub(crate) fn has_version_scoped_records(&self) -> bool {
        !self.vaulted_version_paths.is_empty()
            || !self.vaulted_old_versions.is_empty()
            || self.pending_purge.is_some()
            || !self.renamed_disabled_files.is_empty()
            || self.pending_ops.iter().any(|op| {
                matches!(
                    op,
                    PendingOp::RenamePlugin { .. }
                        | PendingOp::MoveToVault { .. }
                        | PendingOp::RevertPluginRename { .. }
                        | PendingOp::RevertVaultRestore { .. }
                )
            })
    }

    fn prune_unused_records(&mut self) {
        let active: std::collections::HashSet<String> = self
            .disabled_services
            .keys()
            .chain(self.deleted_services.iter())
            .chain(self.awaiting_reboot.iter())
            .chain(self.stopped_services.iter())
            .map(|s| s.to_ascii_lowercase())
            .collect();
        self.service_records
            .retain(|k, _| active.contains(&k.to_ascii_lowercase()));
        self.task_xml_sha256.retain(|name, _| {
            self.deleted_tasks.contains(name) || self.pending_ops.iter().any(|op| {
                matches!(op, PendingOp::DeleteTask { task } | PendingOp::RevertTaskCreate { task }
                    if &task.name == name)
            })
        });
        self.orig_ifeo_debuggers.retain(|k, _| {
            self.ifeo_blocked_exes
                .iter()
                .any(|x| x.eq_ignore_ascii_case(k))
                || self.pending_ops.iter().any(|op| {
                    matches!(op, PendingOp::SetIfeo { exe } | PendingOp::RevertIfeo { exe }
                        if exe.eq_ignore_ascii_case(k))
                })
        });
        if !self.has_version_scoped_records() && !self.has_purged_history() {
            self.source_version = None;
        }
    }
}

#[derive(Debug, Default)]
pub struct RevertOutcome {
    pub logs: Vec<String>,
    pub failures: Vec<String>,
    pub remaining: ServicePruneState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemTool {
    Sc,
    Reg,
    Schtasks,
}

impl SystemTool {
    fn exe_name(self) -> &'static str {
        match self {
            SystemTool::Sc => "sc.exe",
            SystemTool::Reg => "reg.exe",
            SystemTool::Schtasks => "schtasks.exe",
        }
    }
}

#[derive(Debug, Clone)]
struct CmdResult {
    ok: bool,
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl CmdResult {
    fn combined_text(&self) -> String {
        let out = decode_console_bytes(&self.stdout);
        let err = decode_console_bytes(&self.stderr);
        format!("{out}{err}").trim().to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceRegInfo {
    start_mode: String,
    delete_flag: bool,
    depends_on: Vec<String>,
}

/// 应用阶段从编排层传入的运行时上下文（保持旧 `apply()` 接口零变更）。
#[derive(Debug, Default, Clone)]
pub(crate) struct ApplyRuntimeContext {
    /// 进入 `services::apply` 前经 SCM 临时停止且原本处于运行态的服务名（小写），
    /// 用于在 B1/B2 中保留真实的 `was_running = true` 与 `stopped_services` 恢复记录。
    pub originally_running_services: BTreeSet<String>,
    /// 是否处于显式 kill-all 模式（仅在此模式下，OSD B2 按既有写前日志移走 `OSDLauncher.exe` 后，
    /// 会精准结束版本根目录内被外部拉起的 `OSDUtility.exe`，并对刚解锁文件的同卷移入做短时有限重试）。
    pub kill_all_in_version_dir: bool,
    /// 从 SCM 停服阶段透传的受保护/已识别服务进程排除集，OSD B2 二次结束也必须全程遵守。
    pub process_kill_exclusions: crate::infra::process::TerminateExclusions,
}

trait SystemExecutor {
    fn run(&self, tool: SystemTool, args: &[&str]) -> CmdResult;
    fn query_ifeo_debugger(&self, exe: &str) -> Result<Option<String>>;
    fn set_ifeo_debugger(&self, exe: &str, debugger: Option<&str>) -> Result<bool>;
    fn query_service_reg_key(&self, svc: &str) -> Result<Option<ServiceRegInfo>>;
    fn query_service_image(&self, _svc: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn set_service_reg_start_mode(&self, svc: &str, mode: &str) -> Result<()>;
    fn delete_service_reg_key(&self, svc: &str) -> Result<()>;
    fn terminate_osd_utility_in_dir(
        &self,
        _version_dir: &Path,
        _exclusions: &crate::infra::process::TerminateExclusions,
    ) -> Result<crate::infra::process::TerminateExactReport> {
        Ok(crate::infra::process::TerminateExactReport::default())
    }
    fn sleep_ms(&self, ms: u64);
}

trait StateStore {
    fn save(&self, version_dir: &Path, state: &ServicePruneState) -> Result<()>;
}

struct DiskStateStore;

impl StateStore for DiskStateStore {
    fn save(&self, version_dir: &Path, state: &ServicePruneState) -> Result<()> {
        save_state_to_disk(version_dir, state)
    }
}

/// 通过 Win32 `GetSystemDirectoryW` 获取可信 `%SystemRoot%\System32\<rel>` 绝对路径，
/// 彻底避免提权状态下依赖 `PATH` 或当前目录导致的二进制劫持。
#[cfg(windows)]
pub(crate) fn resolve_trusted_system32_rel(rel: &str) -> Result<PathBuf> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = vec![0u16; 260];
    let mut len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        bail!("GetSystemDirectoryW 获取 System32 路径失败");
    }
    if len as usize >= buf.len() {
        buf.resize(len as usize + 1, 0);
        len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len == 0 || len as usize >= buf.len() {
            bail!("GetSystemDirectoryW 重试获取 System32 路径失败");
        }
    }
    let sys_dir = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
    let full = sys_dir.join(rel);
    if !full.is_file() {
        bail!("未在可信系统目录找到工具: {}", full.display());
    }
    backup::ensure_no_reparse_point(&full)?;
    Ok(full)
}

#[cfg(not(windows))]
pub(crate) fn resolve_trusted_system32_rel(rel: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(rel))
}

#[cfg(windows)]
fn resolve_trusted_system_tool(tool: SystemTool) -> Result<PathBuf> {
    resolve_trusted_system32_rel(tool.exe_name())
}

#[cfg(not(windows))]
fn resolve_trusted_system_tool(tool: SystemTool) -> Result<PathBuf> {
    Ok(PathBuf::from(tool.exe_name()))
}

struct RealSystemExecutor;

impl SystemExecutor for RealSystemExecutor {
    fn run(&self, tool: SystemTool, args: &[&str]) -> CmdResult {
        let exe_path = match resolve_trusted_system_tool(tool) {
            Ok(p) => p,
            Err(e) => {
                return CmdResult {
                    ok: false,
                    exit_code: None,
                    stdout: Vec::new(),
                    stderr: format!("{e:#}").into_bytes(),
                };
            }
        };
        match Command::new(&exe_path).args(args).output() {
            Ok(out) => CmdResult {
                ok: out.status.success(),
                exit_code: out.status.code(),
                stdout: out.stdout,
                stderr: out.stderr,
            },
            Err(e) => CmdResult {
                ok: false,
                exit_code: None,
                stdout: Vec::new(),
                stderr: e.to_string().into_bytes(),
            },
        }
    }

    fn query_ifeo_debugger(&self, exe: &str) -> Result<Option<String>> {
        query_ifeo_debugger_reg(exe)
    }

    fn set_ifeo_debugger(&self, exe: &str, debugger: Option<&str>) -> Result<bool> {
        set_ifeo_debugger_reg(exe, debugger)
    }

    fn query_service_reg_key(&self, svc: &str) -> Result<Option<ServiceRegInfo>> {
        query_service_reg_key_os(svc)
    }

    #[cfg(windows)]
    fn query_service_image(&self, svc: &str) -> Result<Option<String>> {
        use winreg::{
            RegKey,
            enums::{HKEY_LOCAL_MACHINE, KEY_READ},
        };
        validate_service_name_syntax(svc)?;
        let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(format!(r"{SERVICES_REG_BASE_KEY}\{svc}"), KEY_READ)
        {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("读取服务 {svc} 注册表键失败")),
        };
        match key.get_value::<String, _>("ImagePath") {
            Ok(image) => Ok(Some(image)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("无法核对 {svc} 的启动路径")),
        }
    }

    fn set_service_reg_start_mode(&self, svc: &str, mode: &str) -> Result<()> {
        set_service_reg_start_mode_os(svc, mode)
    }

    fn delete_service_reg_key(&self, svc: &str) -> Result<()> {
        delete_service_reg_key_os(svc)
    }

    fn terminate_osd_utility_in_dir(
        &self,
        version_dir: &Path,
        exclusions: &crate::infra::process::TerminateExclusions,
    ) -> Result<crate::infra::process::TerminateExactReport> {
        crate::infra::process::terminate_exact_rel_exe_in_dir_excluding(
            version_dir,
            "OSDUtility.exe",
            exclusions,
        )
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

struct GroupDef {
    label: &'static str,
    mode: ServiceMode,
    win_services: &'static [&'static str],
    scheduled_tasks: &'static [&'static str],
    /// 已关联的驱动 INF（在具备 oem#.inf 导出与验证重装回滚前，B2 跳过不可逆 pnputil 卸载）
    driver_infs: &'static [&'static str],
    ifeo_exes: &'static [&'static str],
    /// B1 时仅改后缀 `.disabled`、B2 时移入保险箱移除的动态插件/文件（绝不包含静态导入 DLL）
    b1_disable_files: &'static [&'static str],
    /// B2 时移入保险箱移除的额外独立文件/目录
    b2_remove_paths: &'static [&'static str],
}

fn build_groups(cfg: &ServiceConfig) -> Vec<GroupDef> {
    vec![
        GroupDef {
            label: "垃圾清理与开机加速插件",
            mode: cfg.cleaner_boost,
            win_services: &[],
            scheduled_tasks: &[],
            driver_infs: &[],
            ifeo_exes: &[],
            b1_disable_files: &[
                r"Plugins\PluginJunkCleaner.dll",
                r"Plugins\PluginSystemBoost.dll",
            ],
            b2_remove_paths: &[
                r"Plugins\PluginJunkCleaner.dll",
                r"Plugins\CleanerEngine.dll",
                r"Plugins\CleanerProxy.dll",
                r"Plugins\clean_bin.7z",
                r"Plugins\data",
                r"Plugins\PluginSystemBoost.dll",
                r"Plugins\bootacc.dll",
                r"Plugins\bootacc.hide",
                r"Plugins\bootacc.rule",
                r"Plugins\system_boot_bin.7z",
            ],
        },
        GroupDef {
            label: "网络防护内核驱动 (netfilter2)",
            mode: cfg.net_protect,
            win_services: &["netfilter2"],
            scheduled_tasks: &[],
            driver_infs: &[r"Plugins\netfilter2\netfilter2.inf"],
            ifeo_exes: &[],
            b1_disable_files: &[r"Plugins\PluginNetProtect.dll"],
            b2_remove_paths: &[r"Plugins\PluginNetProtect.dll", r"Plugins\netfilter2"],
        },
        GroupDef {
            label: "应用商店 / 腾讯应用宝 / 换机助手",
            mode: cfg.app_store_bundle,
            win_services: &[],
            scheduled_tasks: &[],
            driver_infs: &[],
            ifeo_exes: &[
                "XaAppStore.exe",
                "PcyybAssistant.exe",
                "AndrowsInstaller.exe",
            ],
            b1_disable_files: &[
                "AppShorePlugs.dll",
                "AppStoreCPlugs.dll",
                "AppStoreHPlugs.dll",
            ],
            b2_remove_paths: &[
                "XaAppStore.exe",
                "AppShorePlugs.dll",
                "AppStoreCPlugs.dll",
                "AppStoreHPlugs.dll",
                "MiMigrateCSharp.dll",
                r"MiSmartShare\PcyybAssistant.exe",
                r"MiSmartShare\pcyyb_sdk_dll.dll",
                r"MiSmartShare\AndrowsInstaller.exe",
            ],
        },
        GroupDef {
            label: "辅助修复插件与开机插件宿主计划任务",
            mode: cfg.aux_plugins_task,
            win_services: &[],
            scheduled_tasks: &[r"\XiaomiPCHostTask"],
            driver_infs: &[],
            ifeo_exes: &["XiaomiPcHost.exe"],
            b1_disable_files: &[
                r"Plugins\PluginAppRepair.dll",
                r"Plugins\PluginAppRecovery.dll",
                r"Plugins\PluginCheckExplorer.dll",
                r"Plugins\PluginECLog.dll",
            ],
            b2_remove_paths: &[
                r"Plugins\PluginAppRepair.dll",
                r"Plugins\PluginAppRepair.json",
                r"Plugins\PluginAppRecovery.dll",
                r"Plugins\PluginCheckExplorer.dll",
                r"Plugins\PluginECLog.dll",
                r"Plugins\missing_dlls",
            ],
        },
        GroupDef {
            label: "音频流转 / 妙播服务",
            mode: cfg.audio_cast,
            win_services: &["MiPlayCastService", "MAFSvr"],
            scheduled_tasks: &[],
            driver_infs: &[
                r"MiSmartShare\Drivers\Audio\MiAudio.inf",
                r"MiSmartShare\Drivers\Audio\VirtualAudio.inf",
            ],
            ifeo_exes: &["MiPCAudio.exe", "MiPlayCastService.exe", "MAFSvr.exe"],
            b1_disable_files: &[],
            // 注意：绝不移除 MiPlayPCAudioDll.dll（被 MiSmartShareDLL.dll 静态导入）
            b2_remove_paths: &[
                r"MiSmartShare\MiPCAudio.exe",
                r"MiSmartShare\MiPlayCastService.exe",
                r"MiSmartShare\MAFSvr.exe",
            ],
        },
        GroupDef {
            label: "跨设备虚拟相机与远程串流服务",
            mode: cfg.camera_stream,
            win_services: &[],
            scheduled_tasks: &[],
            driver_infs: &[
                r"MiSmartShare\Drivers\Camera\avscamera.inf",
                r"MiSmartShare\Drivers\Camera\VirtualCamera.inf",
            ],
            ifeo_exes: &[
                "MiDistributedCameraBroker.exe",
                "MiDistributedCameraBroker32.exe",
                "mistreamservice.exe",
            ],
            b1_disable_files: &[],
            // 注意：绝不移除 MiDistributedCamera.dll（被 MiSmartShareDLL.dll 静态导入）
            b2_remove_paths: &[
                r"MiSmartShare\MiDistributedCameraBroker.exe",
                r"MiSmartShare\MiDistributedCameraBroker32.exe",
                r"MiSmartShare\mistreamservice.exe",
                r"MiSmartShare\MiStreamService.dll",
            ],
        },
        GroupDef {
            label: "应用接力与分布式文件/SMB 共享服务",
            mode: cfg.dist_handoff,
            win_services: &["handoff_service", "dist_service", "DistributedService"],
            scheduled_tasks: &[],
            driver_infs: &[],
            ifeo_exes: &[
                "MiSmartShareHandoff.exe",
                "handoff_svc.exe",
                "dist_service.exe",
                "DistributedService.exe",
                "distfile.exe",
                "SambaServer.exe",
            ],
            b1_disable_files: &[],
            // 注意：绝不移除 dist_*_sdk.dll / lyra_dist_srv_sdk.dll（被 MiSmartShareDLL.dll 静态导入）
            // 6.0.0.39 / 6.0.2.30 / 6.0.2.47 中 handoff_service 程序均位于 MiSmartShare\handoff\handoff_svc.exe，
            // 且 handoff 子目录内全部 DLL 均不属 MiSmartShareDLL.dll 静态导入，移出可彻底杜绝自检复活。
            b2_remove_paths: &[
                r"MiSmartShare\MiSmartShareHandoff.exe",
                r"MiSmartShare\handoff",
                r"MiSmartShare\dist_service.exe",
                r"MiSmartShare\DistributedService.exe",
                r"MiSmartShare\distfile.exe",
                r"MiSmartShare\SambaServer.exe",
                r"MiSmartShare\SambaServer.dll",
                r"MiSmartShare\SambaServer.deps.json",
                r"MiSmartShare\SambaServer.runtimeconfig.json",
            ],
        },
        GroupDef {
            label: "桌面按键 OSD 提示进程",
            mode: cfg.osd,
            win_services: &[],
            scheduled_tasks: &[],
            driver_infs: &[],
            ifeo_exes: &["OSDLauncher.exe", "OSDUtility.exe"],
            b1_disable_files: &[],
            b2_remove_paths: &["OSDLauncher.exe", "OSDUtility.exe"],
        },
        GroupDef {
            label: "防服务自检复活 (FixServiceTool)",
            mode: cfg.anti_resurrect,
            win_services: &[],
            scheduled_tasks: &[],
            driver_infs: &[],
            ifeo_exes: &["FixServiceTool.exe"],
            b1_disable_files: &[],
            // 注意：Update.dll / OneTrackDll.dll 被 MiSmartShareDLL.dll 静态导入，自动更新改由 A3 IL 阻断
            b2_remove_paths: &["FixServiceTool.exe", r"MiSmartShare\FixServiceTool.exe"],
        },
        GroupDef {
            label: "大体积安装包残留清理 (MiService2_Setup 等)",
            mode: cfg.disk_cleanup,
            win_services: &[],
            scheduled_tasks: &[],
            driver_infs: &[],
            ifeo_exes: &[],
            b1_disable_files: &[],
            b2_remove_paths: &[
                "MiService2_Setup.exe",
                "windowsdesktop-runtime-8.0.29-win-x64.exe",
            ],
        },
    ]
}

fn state_file_path(vault_root: &Path) -> PathBuf {
    vault_root.join(STATE_FILE_NAME)
}

pub fn load_state(version_dir: &Path) -> ServicePruneState {
    let p = state_file_path(&backup::vault_root_for(version_dir));
    fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn load_state_checked(version_dir: &Path) -> Result<Option<ServicePruneState>> {
    let vault = backup::vault_root_for(version_dir);
    backup::ensure_no_reparse_point(&vault)?;
    let p = state_file_path(&vault);
    backup::ensure_no_reparse_point(&p)?;
    if !p.try_exists()? {
        return Ok(None);
    }
    load_state_strict(&p).map(Some)
}

pub fn count_vault_disk_items(version_dir: &Path) -> usize {
    fn count_files_rec(dir: &Path) -> usize {
        if backup::ensure_no_reparse_point(dir).is_err() {
            return 0;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        let mut total = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                total += count_files_rec(&path);
            } else if meta.is_file() {
                total += 1;
            }
        }
        total
    }

    let vault = backup::vault_root_for(version_dir);
    if backup::ensure_no_reparse_point(&vault).is_err()
        || backup::ensure_no_reparse_point(&vault.join("old_versions")).is_err()
    {
        return 0;
    }
    let file_count = count_files_rec(&vault.join("files"));
    let old_count = fs::read_dir(vault.join("old_versions"))
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| {
                    fs::symlink_metadata(e.path())
                        .map(|m| m.is_dir())
                        .unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0);
    file_count + old_count
}

fn version_dir_name(version_dir: &Path) -> Option<String> {
    version_dir
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
}

fn check_cross_version_conflict(
    version_dir: &Path,
    state: &ServicePruneState,
) -> Result<(), String> {
    if !state.has_version_scoped_records() {
        return Ok(());
    }
    let cur_ver_opt = version_dir_name(version_dir);
    match (&state.source_version, cur_ver_opt.as_deref()) {
        (Some(src_ver), Some(cur_ver)) if !src_ver.eq_ignore_ascii_case(cur_ver) => Err(format!(
            "⚠ [跨版本隔离拦截] 保险箱备份属于版本 {src_ver}，当前目标版本为 {cur_ver}。请保留备份，在 {src_ver} 目录核对并还原。"
        )),
        (None, cur_opt) => Err(format!(
            "⚠ [来源版本未知拦截] 保险箱状态缺少来源版本标记 source_version（当前目标目录: {}）。请保留保险箱并核实来源版本，禁止自动还原或清空。",
            cur_opt.unwrap_or("unknown")
        )),
        _ => Ok(()),
    }
}

/// 文件补丁、进程或系统变更之前，统一检查保险箱和版本归属。
pub fn preflight_revert(version_dir: &Path) -> Result<()> {
    preflight_vault_and_state(version_dir)
}

pub fn preflight_vault_and_state(version_dir: &Path) -> Result<()> {
    let state = load_state_checked(version_dir)?.unwrap_or_default();
    check_cross_version_conflict(version_dir, &state).map_err(anyhow::Error::msg)?;
    purge::check_recovery(version_dir, &state)?;
    let vault = backup::vault_root_for(version_dir);
    for (old, list) in [
        (false, &state.vaulted_version_paths),
        (true, &state.vaulted_old_versions),
    ] {
        let (base, target) = if old {
            (
                vault.join("old_versions"),
                version_dir.parent().context("缺少产品根目录")?,
            )
        } else {
            (vault.join("files"), version_dir)
        };
        for rel in list {
            let src = backup::safe_join_under(&base, rel)?;
            let dst = backup::safe_join_under(target, rel)?;
            if !src.try_exists()? && !dst.try_exists()? {
                bail!("保险箱中缺少备份且目标不存在，请先核实备份：{rel}");
            }
            if src.try_exists()? && dst.try_exists()? && !backup::paths_equal_recursive(&src, &dst)?
            {
                bail!("目标与保险箱备份不一致，已保留双方文件：{rel}");
            }
        }
    }
    for op in &state.pending_ops {
        match op {
            PendingOp::RenamePlugin { rel_path } => {
                let orig = backup::safe_join_under(version_dir, rel_path)?;
                let mut dis_os = orig.as_os_str().to_os_string();
                dis_os.push(".disabled");
                let dis = PathBuf::from(dis_os);
                if orig.try_exists()? && dis.try_exists()? {
                    bail!("插件 {rel_path} 与 .disabled 同时存在，已保留双方文件");
                }
            }
            PendingOp::MoveToVault {
                rel_path,
                is_old_version,
            } => {
                let (src, vsrc) = if *is_old_version {
                    let name = backup::ensure_safe_single_name(rel_path)?;
                    let root = version_dir.parent().context("缺少产品根目录")?;
                    (root.join(&name), vault.join("old_versions").join(name))
                } else {
                    (
                        backup::safe_join_under(version_dir, rel_path)?,
                        backup::safe_join_under(&vault.join("files"), rel_path)?,
                    )
                };
                if src.try_exists()?
                    && vsrc.try_exists()?
                    && !backup::paths_equal_recursive(&src, &vsrc)?
                {
                    bail!(
                        "原路径与保险箱均存在 {rel_path} 且内容不一致（疑似移入前存在旧备份），已保留双方数据"
                    );
                }
            }
            _ => {}
        }
    }
    crate::patches::background_opt::preflight_vault_only(version_dir)?;
    Ok(())
}

/// 返回本轮 `services::apply` 即将重命名或移入保险箱的目标相对路径（用于在提交 A 层文件前做只读占用检测）。
/// 在线模式下若某分组的 Windows 服务当前仍在运行，跳过该分组需待 `sc stop` 停止的服务二进制，避免误报；
/// 非服务类插件/目录（如 `Plugins\data`、`Plugins\PluginJunkCleaner.dll` 等）以及离线模式下的全部目标均严格检测。
pub(crate) fn planned_file_targets_for_apply(
    version_dir: &Path,
    cfg: &ServiceConfig,
    files_only: bool,
) -> Result<Vec<String>> {
    let mut targets = Vec::new();
    let mut push_if_exists = |rel: &str| -> Result<()> {
        let p = backup::safe_join_under(version_dir, rel)?;
        if p.try_exists()? {
            targets.push(rel.to_string());
        }
        Ok(())
    };

    if let Some(prev) = load_state_checked(version_dir)? {
        for rel in &prev.renamed_disabled_files {
            push_if_exists(&format!("{rel}.disabled"))?;
        }
    }

    for group in build_groups(cfg) {
        match group.mode {
            ServiceMode::Keep => {}
            ServiceMode::DisableB1 => {
                for &rel in group.b1_disable_files {
                    push_if_exists(rel)?;
                }
            }
            ServiceMode::RemoveB2 => {
                let any_win_svc_running = !files_only
                    && group.win_services.iter().any(|svc| {
                        matches!(
                            query_service_info(&RealSystemExecutor, svc),
                            ServiceQuery::Exists {
                                was_running: true,
                                ..
                            }
                        )
                    });
                if any_win_svc_running {
                    // 服务仍在运行时先检测同组用户态插件（如 PluginNetProtect.dll），服务自身文件待 sc stop 后原子移入。
                    for &rel in group.b1_disable_files {
                        push_if_exists(rel)?;
                    }
                } else {
                    for &rel in group.b2_remove_paths {
                        push_if_exists(rel)?;
                    }
                }
            }
        }
    }
    Ok(targets)
}

/// 返回本轮 `services::revert` 即将操作的目标目录内相对路径（供提交 A 层文件前做只读占用检测）。
pub(crate) fn planned_file_targets_for_revert(version_dir: &Path) -> Result<Vec<String>> {
    let mut targets = Vec::new();
    if let Some(state) = load_state_checked(version_dir)? {
        for rel in &state.renamed_disabled_files {
            let dis = format!("{rel}.disabled");
            if backup::safe_join_under(version_dir, &dis)?.try_exists()? {
                targets.push(dis);
            }
        }
    }
    Ok(targets)
}

/// 在文件补丁、关闭进程或修改系统配置前执行的只读全链路预检。
pub(crate) fn preflight_apply_system(
    version_dir: &Path,
    cfg: &ServiceConfig,
    files_only: bool,
) -> Result<()> {
    preflight_system_with_io(version_dir, Some(cfg), files_only, &RealSystemExecutor)
}

/// 在还原文件或回滚后台状态前执行的只读全链路预检。
pub(crate) fn preflight_revert_system(version_dir: &Path, files_only: bool) -> Result<()> {
    preflight_system_with_io(version_dir, None, files_only, &RealSystemExecutor)
}

fn check_pending_reg_backup_read_only(vault: &Path, svc: &str, expected_mode: &str) -> Result<()> {
    let reg_file = backup::safe_join_under(vault, &format!("services/{svc}.reg"))?;
    if !reg_file.is_file() {
        bail!("缺少服务 {svc} 的注册表备份文件: {}", reg_file.display());
    }
    let backup_mode = validated_reg_start_mode(&reg_file, svc)?;
    if backup_mode != expected_mode {
        bail!("服务 {svc} 的 .reg 备份启动类型 ({backup_mode}) 与记录 ({expected_mode}) 不一致");
    }
    Ok(())
}

fn preflight_system_with_io(
    version_dir: &Path,
    target_cfg: Option<&ServiceConfig>,
    files_only: bool,
    exec: &dyn SystemExecutor,
) -> Result<()> {
    if files_only {
        return Ok(());
    }
    let state = load_state_checked(version_dir)?.unwrap_or_default();
    let vault = backup::vault_root_for(version_dir);
    let mut blockers: Vec<String> = Vec::new();
    let mut checked_import_svcs: BTreeSet<String> = BTreeSet::new();
    let mut managed_revertible: BTreeSet<String> = BTreeSet::new();

    // 1. 校验写前日志中尚未收敛的系统操作与待导入状态
    for op in &state.pending_ops {
        match op {
            PendingOp::RevertServiceImport { service } => {
                if let Err(err) = validate_safe_service_name(&service.name) {
                    blockers.push(format!("{err:#}"));
                    continue;
                }
                checked_import_svcs.insert(service.name.to_ascii_lowercase());
                match query_service_info(exec, &service.name) {
                    ServiceQuery::PendingDeleteInScm { .. } => {
                        blockers.push(format!(
                            "服务 {} 处于 SCM 待删锁定中（可能有进程仍持有服务句柄），请彻底退出小米电脑管家或重启 Windows 后重试",
                            service.name
                        ));
                    }
                    ServiceQuery::Error(e) => {
                        blockers.push(format!("查询待还原服务 {} 状态失败: {e}", service.name));
                    }
                    ServiceQuery::Exists { start_mode, .. }
                    | ServiceQuery::RegistryOnly { start_mode } => {
                        match exec.query_service_reg_key(&service.name) {
                            Ok(Some(key))
                                if !key.delete_flag
                                    && key.start_mode == service.orig_start_mode
                                    && start_mode == key.start_mode =>
                            {
                                managed_revertible.insert(service.name.to_ascii_lowercase());
                            }
                            Ok(_) => blockers.push(format!(
                                "待还原服务 {} 当前配置与原记录不一致或仍含待删标记",
                                service.name
                            )),
                            Err(e) => blockers
                                .push(format!("查询服务 {} 注册表失败: {e:#}", service.name)),
                        }
                    }
                    ServiceQuery::NotFound | ServiceQuery::OrphanPendingDelete => {
                        if let Err(err) = check_pending_reg_backup_read_only(
                            &vault,
                            &service.name,
                            &service.orig_start_mode,
                        ) {
                            blockers.push(format!("待导入服务 {} 预检失败: {err:#}", service.name));
                        } else {
                            managed_revertible.insert(service.name.to_ascii_lowercase());
                        }
                    }
                }
            }
            PendingOp::StopService { service }
            | PendingOp::DisableService { service }
            | PendingOp::DeleteService { service }
            | PendingOp::RevertServiceConfig { service }
            | PendingOp::RevertServiceStart { service } => {
                if let ServiceQuery::Error(e) = query_service_info(exec, &service.name) {
                    blockers.push(format!("查询待对账服务 {} 失败: {e}", service.name));
                }
            }
            PendingOp::SetIfeo { exe } => match exec.query_ifeo_debugger(exe) {
                Ok(Some(val)) if val == IFEO_SILENT_STUB => {}
                Ok(cur) if cur == find_map_ci(&state.orig_ifeo_debuggers, exe) => {}
                Ok(_) => blockers.push(format!("IFEO {exe} 已被外部修改，存在对账冲突")),
                Err(e) => blockers.push(format!("查询 IFEO {exe} 失败: {e:#}")),
            },
            PendingOp::RevertIfeo { exe } => {
                if let Err(e) = exec.query_ifeo_debugger(exe) {
                    blockers.push(format!("查询 IFEO {exe} 失败: {e:#}"));
                }
            }
            PendingOp::DisableTask { task } | PendingOp::RevertTaskEnable { task } => {
                if let TaskQuery::Error(e) = query_task_xml(exec, &task.name) {
                    blockers.push(format!("查询计划任务 {} 失败: {e}", task.name));
                }
            }
            PendingOp::DeleteTask { task } | PendingOp::RevertTaskCreate { task } => {
                if let Err(e) = check_task_definition(&state, &vault, &task.name, exec) {
                    blockers.push(format!("核验计划任务 {} 失败: {e:#}", task.name));
                }
            }
            PendingOp::RenamePlugin { .. }
            | PendingOp::MoveToVault { .. }
            | PendingOp::RevertPluginRename { .. }
            | PendingOp::RevertVaultRestore { .. } => {}
        }
    }

    // 2. 校验等待重启核验的服务
    for svc in &state.awaiting_reboot {
        if state.disabled_services.contains_key(svc) {
            continue;
        }
        let Some(rec) = state
            .service_records
            .get(svc)
            .filter(|rec| rec.name == *svc)
        else {
            blockers.push(format!("缺少待重启服务 {svc} 的原始记录"));
            continue;
        };
        match query_service_info(exec, svc) {
            ServiceQuery::Exists { start_mode, .. } | ServiceQuery::RegistryOnly { start_mode } => {
                match exec.query_service_reg_key(svc) {
                    Ok(Some(key))
                        if !key.delete_flag
                            && key.start_mode == rec.orig_start_mode
                            && start_mode == key.start_mode =>
                    {
                        managed_revertible.insert(svc.to_ascii_lowercase());
                    }
                    Ok(_) => {
                        blockers.push(format!("待重启核验服务 {svc} 当前配置已变化或仍含待删标记"))
                    }
                    Err(e) => blockers.push(format!("查询服务 {svc} 注册表失败: {e:#}")),
                }
            }
            ServiceQuery::NotFound | ServiceQuery::OrphanPendingDelete => {
                if let Err(err) =
                    check_pending_reg_backup_read_only(&vault, svc, &rec.orig_start_mode)
                {
                    blockers.push(format!("待重启服务 {svc} 备份校验失败: {err:#}"));
                } else {
                    managed_revertible.insert(svc.to_ascii_lowercase());
                }
            }
            ServiceQuery::PendingDeleteInScm { .. } => {
                blockers.push(format!(
                    "待重启服务 {svc} 处于 SCM 待删锁定中，请彻底退出小米电脑管家或重启后重试"
                ));
            }
            ServiceQuery::Error(e) => blockers.push(format!("查询服务 {svc} 失败: {e}")),
        }
    }

    // 3. 校验已删除服务及其待导入 .reg 备份（含 DeleteFlag=1 毒备份拦截）
    for svc in &state.deleted_services {
        if checked_import_svcs.contains(&svc.to_ascii_lowercase()) {
            continue;
        }
        if let Err(err) = validate_safe_service_name(svc) {
            blockers.push(format!("{err:#}"));
            continue;
        }
        match query_service_info(exec, svc) {
            ServiceQuery::NotFound | ServiceQuery::OrphanPendingDelete => {
                let reg_file = match backup::safe_join_under(&vault, &format!("services/{svc}.reg"))
                {
                    Ok(p) => p,
                    Err(err) => {
                        blockers.push(format!("{err:#}"));
                        continue;
                    }
                };
                if !reg_file.is_file() {
                    blockers.push(format!(
                        "缺少服务 {svc} 注册表备份文件: {}",
                        reg_file.display()
                    ));
                    continue;
                }
                match validated_reg_start_mode(&reg_file, svc) {
                    Ok(backup_mode) => {
                        if let Some(rec) = state.service_records.get(svc)
                            && (rec.name != *svc || rec.orig_start_mode != backup_mode)
                        {
                            blockers.push(format!("服务 {svc} 的原始记录与 .reg 备份不一致"));
                        } else {
                            managed_revertible.insert(svc.to_ascii_lowercase());
                        }
                    }
                    Err(err) => blockers.push(format!("{err:#}")),
                }
            }
            ServiceQuery::PendingDeleteInScm { .. } => {
                blockers.push(format!(
                    "服务 {svc} 仍在 SCM 待删锁定中（可能有进程仍持有服务句柄），请彻底退出小米电脑管家或重启 Windows 后再还原"
                ));
            }
            ServiceQuery::Error(e) => blockers.push(format!("无法确认服务 {svc} 状态: {e}")),
            ServiceQuery::Exists { .. } | ServiceQuery::RegistryOnly { .. } => {
                blockers.push(format!("同名服务 {svc} 已存在，与已删除还原记录冲突"));
            }
        }
    }

    // 4. 校验 B1 禁用服务的当前可还原性
    for (svc, orig_mode) in &state.disabled_services {
        if let Err(err) =
            validate_safe_service_name(svc).and_then(|_| validate_safe_start_mode(orig_mode))
        {
            blockers.push(format!("{err:#}"));
            continue;
        }
        if let Some(rec) = state.service_records.get(svc)
            && (rec.name != *svc || rec.orig_start_mode != *orig_mode)
        {
            blockers.push(format!("服务 {svc} 的原始禁用记录不一致"));
            continue;
        }
        match query_service_info(exec, svc) {
            ServiceQuery::Exists { start_mode, .. } | ServiceQuery::RegistryOnly { start_mode }
                if start_mode == *orig_mode || start_mode == "disabled" =>
            {
                managed_revertible.insert(svc.to_ascii_lowercase());
            }
            ServiceQuery::PendingDeleteInScm { .. } => blockers.push(format!(
                "已禁用服务 {svc} 处于 SCM 待删锁定中，请先彻底退出小米电脑管家或重启后重试"
            )),
            ServiceQuery::OrphanPendingDelete => blockers.push(format!(
                "已禁用服务 {svc} 存在孤儿待删注册表键（SCM=1060 且 DeleteFlag=1），请先核对清理后再试"
            )),
            other => blockers.push(format!(
                "不能确认禁用服务 {svc} 处于可还原状态: {other:?}"
            )),
        }
    }

    // 5. 只读校验待还原计划任务 XML 与现存任务冲突
    for task in &state.deleted_tasks {
        let xml_fn = match task_xml_safe_filename(task) {
            Ok(n) => n,
            Err(err) => {
                blockers.push(format!("{err:#}"));
                continue;
            }
        };
        let xml_path = backup::safe_join_under(&vault, &format!("tasks/{xml_fn}"))?;
        if !xml_path.is_file() {
            blockers.push(format!(
                "缺少计划任务 {task} XML 备份文件: {}",
                xml_path.display()
            ));
            continue;
        }
        let raw = fs::read(&xml_path)
            .with_context(|| format!("读取计划任务 XML 备份失败: {}", xml_path.display()))?;
        let normalized = match normalize_task_xml_to_utf16le(&raw) {
            Ok(b) => b,
            Err(err) => {
                blockers.push(format!("计划任务 {task} XML 备份校验失败: {err:#}"));
                continue;
            }
        };
        if let Err(err) = validate_task_xml_bytes(&normalized, Some(task)) {
            blockers.push(format!("计划任务 {task} XML 备份校验失败: {err:#}"));
            continue;
        }
        if let Some(digest) = state.task_xml_sha256.get(task)
            && *digest != task_xml_digest(&normalized)
        {
            blockers.push(format!("计划任务 {task} 的 XML 备份摘要已变化"));
            continue;
        }
        match query_task_xml(exec, task) {
            TaskQuery::NotFound => {}
            TaskQuery::Error(e) => blockers.push(format!("查询计划任务 {task} 失败: {e}")),
            TaskQuery::Exists { raw_xml } => {
                if normalize_task_xml_to_utf16le(&raw_xml).ok().as_ref() != Some(&normalized) {
                    blockers.push(format!(
                        "同名计划任务 {task} 的定义与备份不同，未覆盖现有任务"
                    ));
                }
            }
        }
    }

    // 6. 若为 Apply，核查本轮启用分组涉及的目标服务与任务是否处于阻塞态
    if let Some(cfg) = target_cfg {
        for group in build_groups(cfg) {
            if group.mode == ServiceMode::Keep {
                continue;
            }
            for &svc in group.win_services {
                if managed_revertible.contains(&svc.to_ascii_lowercase()) {
                    continue;
                }
                match query_service_info(exec, svc) {
                    ServiceQuery::PendingDeleteInScm { .. } => blockers.push(format!(
                        "目标分组「{}」中的服务 {svc} 处于 SCM 待删锁定中，请先彻底退出小米电脑管家或重启后重试",
                        group.label
                    )),
                    ServiceQuery::OrphanPendingDelete => blockers.push(format!(
                        "目标分组「{}」中的服务 {svc} 存在孤儿待删注册表键（SCM=1060 且 DeleteFlag=1），请先清理该残留键或运行 BetterMiPC_CLI recover-service-backup",
                        group.label
                    )),
                    ServiceQuery::Error(e) => blockers.push(format!(
                        "查询目标分组「{}」中的服务 {svc} 失败: {e}",
                        group.label
                    )),
                    ServiceQuery::Exists { .. } | ServiceQuery::RegistryOnly { .. } => {
                        if group.mode == ServiceMode::RemoveB2
                            && exec
                                .query_service_reg_key(svc)
                                .ok()
                                .flatten()
                                .is_some_and(|r| r.delete_flag)
                        {
                            blockers.push(format!(
                                "目标分组「{}」中的服务 {svc} 注册表含有 DeleteFlag=1，禁止导出与修改",
                                group.label
                            ));
                        }
                    }
                    ServiceQuery::NotFound => {}
                }
            }
            for &task in group.scheduled_tasks {
                if let TaskQuery::Error(e) = query_task_xml(exec, task) {
                    blockers.push(format!(
                        "查询目标分组「{}」中的计划任务 {task} 失败: {e}",
                        group.label
                    ));
                }
            }
        }
    }

    if !blockers.is_empty() {
        bail!(
            "后台服务/状态预检未通过（本次尚未修改任何文件或系统配置）：\n{}",
            blockers.join("\n")
        );
    }
    Ok(())
}

fn load_state_strict(state_path: &Path) -> Result<ServicePruneState> {
    backup::ensure_no_reparse_point(state_path)?;
    let text = fs::read_to_string(state_path)
        .with_context(|| format!("读取状态文件失败: {}", state_path.display()))?;
    serde_json::from_str(&text).with_context(|| {
        format!(
            "解析状态文件失败（已保留原文件未删除）: {}",
            state_path.display()
        )
    })
}

fn save_state_to_disk(version_dir: &Path, state: &ServicePruneState) -> Result<()> {
    let vault = backup::vault_root_for(version_dir);
    let p = state_file_path(&vault);
    if !state.has_any_persisted_data() {
        if p.is_file() {
            backup::ensure_no_reparse_point(&p)?;
            fs::remove_file(&p).with_context(|| format!("清理空状态文件失败: {}", p.display()))?;
        }
        return Ok(());
    }
    backup::ensure_trusted_vault_dir(&vault)?;
    let json = serde_json::to_string_pretty(state)?;
    backup::write_file_atomic(&p, json.as_bytes())
}

fn begin_pending_op(
    version_dir: &Path,
    state: &mut ServicePruneState,
    store: &dyn StateStore,
    op: PendingOp,
) -> Result<()> {
    if !state.pending_ops.contains(&op) {
        state.pending_ops.push(op);
    }
    store
        .save(version_dir, state)
        .context("写入写前日志失败，已中止对应系统/文件变更以保证可恢复性")
}

fn clear_pending_op(state: &mut ServicePruneState, op: &PendingOp) {
    state.pending_ops.retain(|x| x != op);
}

fn validate_service_name_syntax(svc: &str) -> Result<()> {
    if svc.is_empty()
        || svc.len() > 128
        || !svc
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || svc.contains("..")
    {
        bail!("安全护栏拦截：非法服务名 ({svc})");
    }
    Ok(())
}

fn validate_safe_service_name(svc: &str) -> Result<()> {
    validate_service_name_syntax(svc)?;
    if is_protected_service(svc) {
        bail!("安全护栏触发：拒绝操作受保护核心互联服务 {svc}");
    }
    Ok(())
}

fn validate_safe_task_name(task: &str) -> Result<()> {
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

fn validate_safe_exe_name(exe: &str) -> Result<()> {
    if exe.is_empty()
        || !exe.to_ascii_lowercase().ends_with(".exe")
        || exe.contains('\\')
        || exe.contains('/')
        || exe.contains("..")
        || !exe
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!("安全护栏拦截：非法可执行文件名 ({exe})");
    }
    if is_protected_rel_path(exe) {
        bail!("安全护栏触发：拒绝操作受保护进程 {exe}");
    }
    Ok(())
}

fn validate_safe_start_mode(mode: &str) -> Result<()> {
    match mode {
        "boot" | "system" | "auto" | "delayed-auto" | "demand" | "disabled" => Ok(()),
        other => bail!("安全护栏拦截：非法服务启动类型 ({other})"),
    }
}

fn task_xml_safe_filename(task: &str) -> Result<String> {
    validate_safe_task_name(task)?;
    let safe_name = task.trim_start_matches('\\').replace('\\', "_");
    backup::ensure_safe_single_name(&format!("{safe_name}.xml"))?;
    Ok(format!("{safe_name}.xml"))
}

#[cfg(windows)]
pub(crate) fn decode_console_bytes(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte_str: *const u8,
            cb_multi_byte: i32,
            wide_char_str: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }
    const CP_ACP: u32 = 0;
    const CP_OEMCP: u32 = 1;
    const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;

    if let Ok(len) = i32::try_from(raw.len())
        && len > 0
    {
        for cp in [CP_OEMCP, CP_ACP] {
            let needed = unsafe {
                MultiByteToWideChar(
                    cp,
                    MB_ERR_INVALID_CHARS,
                    raw.as_ptr(),
                    len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = unsafe {
                    MultiByteToWideChar(
                        cp,
                        MB_ERR_INVALID_CHARS,
                        raw.as_ptr(),
                        len,
                        wide.as_mut_ptr(),
                        needed,
                    )
                };
                if written > 0 {
                    wide.truncate(written as usize);
                    return String::from_utf16_lossy(&wide);
                }
            }
        }
    }
    String::from_utf8_lossy(raw).into_owned()
}

#[cfg(not(windows))]
pub(crate) fn decode_console_bytes(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

pub(crate) fn decode_utf16_bom(raw: &[u8]) -> Result<Option<String>> {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let (chunks, rem) = raw[2..].as_chunks::<2>();
        if !rem.is_empty() {
            bail!("UTF-16LE 数据字节数为奇数，文件可能已截断");
        }
        let units: Vec<u16> = chunks.iter().map(|c| u16::from_le_bytes(*c)).collect();
        let s = String::from_utf16(&units).context("UTF-16LE 解码失败（包含无效代理项）")?;
        return Ok(Some(s));
    }
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let (chunks, rem) = raw[2..].as_chunks::<2>();
        if !rem.is_empty() {
            bail!("UTF-16BE 数据字节数为奇数，文件可能已截断");
        }
        let units: Vec<u16> = chunks.iter().map(|c| u16::from_be_bytes(*c)).collect();
        let s = String::from_utf16(&units).context("UTF-16BE 解码失败（包含无效代理项）")?;
        return Ok(Some(s));
    }
    Ok(None)
}

fn extract_xml_declared_encoding(text: &str) -> Option<String> {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with("<?xml") {
        return None;
    }
    let end = trimmed.find("?>")?;
    let decl = &trimmed[..end];
    let lower = decl.to_ascii_lowercase();
    let idx = lower.find("encoding")?;
    let rest = &decl[idx + "encoding".len()..];
    let eq = rest.find('=')?;
    let after_eq = rest[eq + 1..].trim_start();
    let quote = after_eq.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &after_eq[1..];
    let close = inner.find(quote)?;
    Some(inner[..close].trim().to_string())
}

fn extract_xml_task_uri(text: &str) -> Option<String> {
    let start_tag = text.find("<URI>")?;
    let rest = &text[start_tag + 5..];
    let end_tag = rest.find("</URI>")?;
    Some(rest[..end_tag].trim().to_string())
}

fn set_xml_encoding_to_utf16(text: &str) -> String {
    let body = text.trim_start_matches('\u{feff}').trim();
    if body.starts_with("<?xml")
        && let Some(end) = body.find("?>")
    {
        let decl = &body[..end];
        let after = &body[end + 2..];
        let lower = decl.to_ascii_lowercase();
        let new_decl = if let Some(idx) = lower.find("encoding")
            && let Some(eq_rel) = decl[idx + "encoding".len()..].find('=')
        {
            let val_start_raw = idx + "encoding".len() + eq_rel + 1;
            let after_eq = &decl[val_start_raw..];
            let ws_len = after_eq.len() - after_eq.trim_start().len();
            let q_pos = val_start_raw + ws_len;
            let bytes = decl.as_bytes();
            if q_pos < bytes.len() && (bytes[q_pos] == b'"' || bytes[q_pos] == b'\'') {
                let quote = bytes[q_pos] as char;
                if let Some(close_rel) = decl[q_pos + 1..].find(quote) {
                    let close_pos = q_pos + 1 + close_rel + 1;
                    format!("{}encoding=\"UTF-16\"{}", &decl[..idx], &decl[close_pos..])
                } else {
                    format!("{decl} encoding=\"UTF-16\"")
                }
            } else {
                format!("{decl} encoding=\"UTF-16\"")
            }
        } else {
            format!("{decl} encoding=\"UTF-16\"")
        };
        return format!("{new_decl}?>{after}");
    }
    format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n{body}")
}

/// 将 `schtasks /Query /XML` 或历史旧保险箱的原始字节规范化为
/// **带 UTF-16LE BOM (`0xFF 0xFE`) 且声明 `encoding="UTF-16"` 严格一致**的标准 Windows 计划任务 XML。
pub fn normalize_task_xml_to_utf16le(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.is_empty() {
        bail!("计划任务 XML 内容为空");
    }

    let decoded = if let Some(s) = decode_utf16_bom(raw)? {
        s
    } else if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8(raw[3..].to_vec()).context("计划任务 XML UTF-8 BOM 解码失败")?
    } else {
        decode_console_bytes(raw)
    };

    if decoded.contains('\0') {
        bail!("计划任务 XML 包含非法 NUL 字节");
    }
    if decoded.contains('\u{fffd}') {
        bail!("计划任务 XML 包含无法识别的替换字符 (U+FFFD)");
    }

    // 先折叠 schtasks 常见的 `\r\r\n`（避免误拆成双空行），再统一规范为标准 `\r\n`
    let mut collapsed = decoded;
    while collapsed.contains("\r\r\n") {
        collapsed = collapsed.replace("\r\r\n", "\r\n");
    }
    let normalized = collapsed
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim()
        .replace('\n', "\r\n");

    let with_decl = set_xml_encoding_to_utf16(&normalized);
    let mut out = Vec::with_capacity(2 + with_decl.len() * 2 + 4);
    out.extend_from_slice(&[0xFF, 0xFE]);
    for unit in with_decl.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[b'\r', 0, b'\n', 0]);

    validate_task_xml_bytes(&out, None)?;
    Ok(out)
}

/// 严格校验计划任务 XML 字节流：
/// - 实际编码与 XML `encoding="..."` 声明严格一致（拒绝 UTF-8 假冒 UTF-16）
/// - 拒绝 `<!DOCTYPE` / `<!ENTITY`（防范 XXE / 实体扩展攻击）
/// - 校验 `<Task>...</Task>` 唯一完整根节点；若提供 `expected_task` 且 XML 含 `<URI>`，强制校验一致。
pub fn validate_task_xml_bytes(raw: &[u8], expected_task: Option<&str>) -> Result<()> {
    if raw.is_empty() {
        bail!("计划任务 XML 文件为空");
    }

    let (text, is_utf16) = if let Some(s) = decode_utf16_bom(raw)? {
        (s, true)
    } else {
        let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
        let s =
            std::str::from_utf8(slice).context("计划任务 XML 既无 UTF-16 BOM 也不是合法 UTF-8")?;
        (s.to_string(), false)
    };

    if text.contains('\0') || text.contains('\u{fffd}') {
        bail!("计划任务 XML 包含非法 NUL 或替换字符");
    }

    let upper = text.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        bail!("安全护栏拦截：计划任务 XML 禁止包含 DOCTYPE 或 ENTITY 声明");
    }

    if let Some(decl_enc) = extract_xml_declared_encoding(&text) {
        let lower = decl_enc.to_ascii_lowercase();
        if is_utf16 && !lower.starts_with("utf-16") {
            bail!("计划任务 XML 编码冲突：文件为 UTF-16，但声明 encoding=\"{decl_enc}\"");
        }
        if !is_utf16 && lower != "utf-8" {
            bail!("计划任务 XML 编码冲突：文件为 UTF-8，但声明 encoding=\"{decl_enc}\"");
        }
    }

    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.matches("<Task").count() != 1 || !trimmed.ends_with("</Task>") {
        bail!("计划任务 XML 缺少唯一完整的 <Task>...</Task> 根节点");
    }

    if let Some(expected) = expected_task
        && let Some(uri) = extract_xml_task_uri(trimmed)
        && !uri.eq_ignore_ascii_case(expected)
    {
        bail!("安全护栏拦截：计划任务 XML 的 <URI> ({uri}) 与目标任务 ({expected}) 不一致");
    }

    Ok(())
}

pub fn validate_task_xml_file(path: &Path, expected_task: Option<&str>) -> Result<()> {
    backup::ensure_no_reparse_point(path)?;
    let raw =
        fs::read(path).with_context(|| format!("读取计划任务 XML 备份失败: {}", path.display()))?;
    validate_task_xml_bytes(&raw, expected_task)
        .with_context(|| format!("校验计划任务 XML 备份失败: {}", path.display()))
}

fn ensure_valid_task_xml_for_restore(path: &Path, expected_task: &str) -> Result<bool> {
    backup::ensure_no_reparse_point(path)?;
    let raw =
        fs::read(path).with_context(|| format!("读取计划任务 XML 备份失败: {}", path.display()))?;
    if validate_task_xml_bytes(&raw, Some(expected_task)).is_ok() {
        return Ok(false);
    }
    let repaired = normalize_task_xml_to_utf16le(&raw)
        .with_context(|| format!("修复计划任务 XML 编码失败: {}", path.display()))?;
    validate_task_xml_bytes(&repaired, Some(expected_task))?;
    backup::write_file_atomic(path, &repaired)?;
    validate_task_xml_file(path, Some(expected_task))?;
    Ok(true)
}

/// 严格校验 `.reg` 服务备份：
/// 1. 合法注册表文件头（`Windows Registry Editor Version 5.00` 或 `REGEDIT4`）
/// 2. 禁止任何删除键语法 `[-HKEY_...]`
/// 3. **每一个** `[...]` 节头都必须严格位于 `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\<svc>` 及其子键内，
///    防范提权导入被篡改的越权注册表项！
/// 4. 必须包含目标服务根键，且拒绝包含 `DeleteFlag!=0` 的待删态毒快照。
pub fn validate_reg_backup_file(path: &Path, service_name: &str) -> Result<()> {
    validated_reg_start_mode(path, service_name).map(|_| ())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedRegBackup {
    start_mode: &'static str,
    delete_flag: bool,
    display_name: Option<String>,
}

fn unescape_reg_string(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return None,
            }
        } else {
            out.push(ch);
        }
    }
    (!out.is_empty() && !out.chars().any(|c| c.is_control())).then_some(out)
}

fn parse_reg_backup(path: &Path, service_name: &str) -> Result<ParsedRegBackup> {
    validate_safe_service_name(service_name)?;
    backup::ensure_no_reparse_point(path)?;
    let raw =
        fs::read(path).with_context(|| format!("读取服务 .reg 备份失败: {}", path.display()))?;
    if raw.len() < 32 {
        bail!(
            "服务 .reg 备份体积异常偏小 ({} B): {}",
            raw.len(),
            path.display()
        );
    }
    let text = if let Some(s) = decode_utf16_bom(&raw)? {
        s
    } else {
        let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
        std::str::from_utf8(slice)
            .with_context(|| format!("服务 .reg 备份编码非法: {}", path.display()))?
            .to_string()
    };

    if text.contains('\0') {
        bail!("服务 .reg 备份包含非法 NUL 字节: {}", path.display());
    }

    let cleaned = text.trim_start_matches('\u{feff}');
    let mut lines = cleaned.lines();
    let first = lines.next().unwrap_or("").trim();
    if first != "Windows Registry Editor Version 5.00" && first != "REGEDIT4" {
        bail!("服务 .reg 备份缺少合法注册表文件头: {}", path.display());
    }

    let root_key_lower = format!(
        "hkey_local_machine\\system\\currentcontrolset\\services\\{}",
        service_name.to_ascii_lowercase()
    );
    let subkey_prefix_lower = format!("{root_key_lower}\\");

    let mut found_root = false;
    let mut section_count = 0usize;
    let mut at_root = false;
    let mut start = None;
    let mut delayed = false;
    let mut delete_flag = false;
    let mut display_name = None;

    for raw_line in lines {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                bail!("服务 .reg 备份包含未闭合节头: {line}");
            }
            let inner = &line[1..line.len() - 1];
            if inner.starts_with('-') {
                bail!("安全护栏拦截：服务 .reg 备份禁止包含删除键指令 ({line})");
            }
            if inner.contains("..") {
                bail!("安全护栏拦截：服务 .reg 备份节头包含非法路径段 ({line})");
            }
            let inner_lower = inner.to_ascii_lowercase();
            at_root = inner_lower == root_key_lower;
            if at_root {
                found_root = true;
            } else if !inner_lower.starts_with(&subkey_prefix_lower) {
                bail!("安全护栏拦截：服务 .reg 备份包含目标服务范围之外的越权注册表键 ({line})");
            }
            section_count += 1;
        } else if at_root && let Some((lhs, rhs)) = line.split_once('=') {
            let key_lower = lhs.trim().to_ascii_lowercase();
            let val_trimmed = rhs.trim();
            let val_lower = val_trimmed.to_ascii_lowercase();
            if key_lower == "\"start\"" {
                let hex = val_lower
                    .strip_prefix("dword:")
                    .with_context(|| format!("服务 .reg 备份 Start 值格式非法: {line}"))?;
                start = Some(u32::from_str_radix(hex.trim(), 16)?);
            } else if key_lower == "\"delayedautostart\"" {
                let hex = val_lower.strip_prefix("dword:").with_context(|| {
                    format!("服务 .reg 备份 DelayedAutostart 值格式非法: {line}")
                })?;
                delayed = u32::from_str_radix(hex.trim(), 16)? != 0;
            } else if key_lower == "\"deleteflag\"" {
                let hex = val_lower
                    .strip_prefix("dword:")
                    .with_context(|| format!("服务 .reg 备份 DeleteFlag 值格式非法: {line}"))?;
                if u32::from_str_radix(hex.trim(), 16)? != 0 {
                    delete_flag = true;
                }
            } else if key_lower == "\"displayname\"" {
                display_name = unescape_reg_string(val_trimmed);
            }
        }
    }

    if section_count == 0 || !found_root {
        bail!(
            "服务 .reg 备份未包含目标服务根键 {service_name}: {}",
            path.display()
        );
    }
    let start_mode = match start {
        Some(0) => "boot",
        Some(1) => "system",
        Some(2) if delayed => "delayed-auto",
        Some(2) => "auto",
        Some(3) => "demand",
        Some(4) => "disabled",
        _ if delete_flag => "disabled",
        _ => bail!("服务 {service_name} 的备份缺少有效的根键 Start 值"),
    };
    Ok(ParsedRegBackup {
        start_mode,
        delete_flag,
        display_name,
    })
}

fn validated_reg_start_mode(path: &Path, service_name: &str) -> Result<&'static str> {
    let parsed = parse_reg_backup(path, service_name)?;
    if parsed.delete_flag {
        bail!(
            "服务 {service_name} 的 .reg 备份包含 DeleteFlag=1（属于待删态毒快照，禁止导入；可用 BetterMiPC_CLI recover-service-backup 脱困或手动核对保险箱）"
        );
    }
    Ok(parsed.start_mode)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ServiceQuery {
    Exists {
        start_mode: String,
        was_running: bool,
    },
    /// SCM 返回 1060（如刚经 reg import 写回、尚未重启加载），但注册表服务键已存在
    RegistryOnly {
        start_mode: String,
    },
    /// SCM 仍持有记录（如 sc qc==0 或 1072）且标记待删除，确需停进程/重启释放句柄
    PendingDeleteInScm {
        was_running: bool,
    },
    /// SCM 返回 1060 但注册表残留 DeleteFlag=1（常见于异常残留或毒备份导入），可直接删键自愈
    OrphanPendingDelete,
    NotFound,
    Error(String),
}

pub(crate) fn is_access_denied_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("access is denied")
        || text.contains("拒绝访问")
        || lower.contains("failed 5:")
        || lower.contains("error 5:")
}

pub(crate) fn parse_start_mode_from_qc(qc_txt: &str) -> Option<String> {
    for line in qc_txt.lines() {
        let upper = line.trim().to_ascii_uppercase();
        if upper.contains("START_TYPE") {
            if upper.contains("AUTO_START") {
                if upper.contains("DELAYED") {
                    return Some("delayed-auto".into());
                }
                return Some("auto".into());
            } else if upper.contains("DEMAND_START") {
                return Some("demand".into());
            } else if upper.contains("DISABLED") {
                return Some("disabled".into());
            } else if upper.contains("SYSTEM_START") {
                return Some("system".into());
            } else if upper.contains("BOOT_START") {
                return Some("boot".into());
            }
        }
    }
    None
}

fn wait_service_stopped(exec: &dyn SystemExecutor, svc: &str) {
    for attempt in 0..20 {
        let q = exec.run(SystemTool::Sc, &["query", svc]);
        if !q.ok {
            return;
        }
        let upper = q.combined_text().to_ascii_uppercase();
        if upper.contains("STOPPED")
            || (!upper.contains("RUNNING")
                && !upper.contains("STOP_PENDING")
                && !upper.contains("START_PENDING"))
        {
            return;
        }
        if attempt + 1 < 20 {
            exec.sleep_ms(150);
        }
    }
}

fn wait_service_deleted(exec: &dyn SystemExecutor, svc: &str, del_ok: bool) -> ServiceQuery {
    let mut post_q = query_service_info(exec, svc);
    if !del_ok || matches!(post_q, ServiceQuery::NotFound | ServiceQuery::Error(_)) {
        return post_q;
    }
    for _ in 0..15 {
        exec.sleep_ms(200);
        post_q = query_service_info(exec, svc);
        if matches!(post_q, ServiceQuery::NotFound | ServiceQuery::Error(_)) {
            break;
        }
    }
    post_q
}

fn query_service_info(exec: &dyn SystemExecutor, svc: &str) -> ServiceQuery {
    let qc = exec.run(SystemTool::Sc, &["qc", svc]);
    if !qc.ok {
        let txt = qc.combined_text();
        let lower = txt.to_ascii_lowercase();
        if !is_access_denied_text(&txt)
            && (qc.exit_code == Some(1060)
                || txt.contains("1060")
                || lower.contains("does not exist")
                || txt.contains("指定的服务未安装"))
        {
            return match exec.query_service_reg_key(svc) {
                Ok(None) => ServiceQuery::NotFound,
                Ok(Some(reg)) if reg.delete_flag => ServiceQuery::OrphanPendingDelete,
                Ok(Some(reg)) => ServiceQuery::RegistryOnly {
                    start_mode: reg.start_mode,
                },
                Err(err) => ServiceQuery::Error(format!("查询服务 {svc} 注册表键失败: {err:#}")),
            };
        }
        if qc.exit_code == Some(1072)
            || txt.contains("1072")
            || lower.contains("marked for deletion")
            || txt.contains("已标记为删除")
        {
            return ServiceQuery::PendingDeleteInScm { was_running: false };
        }
        return ServiceQuery::Error(format!("sc qc {svc} 失败 (code={:?}): {txt}", qc.exit_code));
    }

    let qc_txt = qc.combined_text();
    let Some(start_mode) = parse_start_mode_from_qc(&qc_txt) else {
        return ServiceQuery::Error(format!("无法解析服务 {svc} 的 START_TYPE: {qc_txt}"));
    };

    let q = exec.run(SystemTool::Sc, &["query", svc]);
    if !q.ok {
        let txt = q.combined_text();
        let lower = txt.to_ascii_lowercase();
        if q.exit_code == Some(1060) || (!is_access_denied_text(&txt) && txt.contains("1060")) {
            return match exec.query_service_reg_key(svc) {
                Ok(None) => ServiceQuery::NotFound,
                Ok(Some(reg)) if reg.delete_flag => ServiceQuery::OrphanPendingDelete,
                Ok(Some(reg)) => ServiceQuery::RegistryOnly {
                    start_mode: reg.start_mode,
                },
                Err(err) => ServiceQuery::Error(format!("查询服务 {svc} 注册表键失败: {err:#}")),
            };
        }
        if q.exit_code == Some(1072)
            || txt.contains("1072")
            || lower.contains("marked for deletion")
            || txt.contains("已标记为删除")
        {
            return ServiceQuery::PendingDeleteInScm { was_running: false };
        }
        return ServiceQuery::Error(format!(
            "sc query {svc} 失败 (code={:?}): {txt}",
            q.exit_code
        ));
    }
    let q_txt = q.combined_text();
    let q_upper = q_txt.to_ascii_uppercase();
    let was_running = q_upper.contains("RUNNING") || q_upper.contains("START_PENDING");

    // 当进程仍持有 SCM 句柄时 sc qc/query 仍可能返回 0，必须交叉核查注册表 DeleteFlag。
    match exec.query_service_reg_key(svc) {
        Ok(Some(reg)) if reg.delete_flag => {
            return ServiceQuery::PendingDeleteInScm { was_running };
        }
        Ok(Some(_)) => {}
        Ok(None) => {
            #[cfg(any(windows, test))]
            return ServiceQuery::Error(format!(
                "服务 {svc} 已在 SCM 中存在但注册表键缺失或查询竞态，请重试"
            ));
        }
        Err(err) => {
            return ServiceQuery::Error(format!("查询服务 {svc} 注册表键失败: {err:#}"));
        }
    }

    ServiceQuery::Exists {
        start_mode,
        was_running,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TaskQuery {
    Exists { raw_xml: Vec<u8> },
    NotFound,
    Error(String),
}

fn query_task_xml(exec: &dyn SystemExecutor, task: &str) -> TaskQuery {
    let res = exec.run(SystemTool::Schtasks, &["/Query", "/TN", task, "/XML"]);
    if res.ok {
        return TaskQuery::Exists {
            raw_xml: res.stdout,
        };
    }
    let txt = res.combined_text();
    let lower = txt.to_ascii_lowercase();
    if !is_access_denied_text(&txt)
        && (lower.contains("cannot find the file")
            || lower.contains("cannot find the path")
            || txt.contains("找不到指定的文件")
            || txt.contains("找不到指定的路径"))
    {
        return TaskQuery::NotFound;
    }
    TaskQuery::Error(format!(
        "schtasks /Query {task} 失败 (code={:?}): {txt}",
        res.exit_code
    ))
}

fn task_xml_digest(normalized: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(normalized))
}

/// 返回 false 仅表示任务确实不存在。名称相同但内容不同的任务绝不认领。
fn check_task_definition(
    state: &ServicePruneState,
    vault: &Path,
    name: &str,
    exec: &dyn SystemExecutor,
) -> Result<bool> {
    let path = backup::safe_join_under(vault, &format!("tasks/{}", task_xml_safe_filename(name)?))?;
    let expected = normalize_task_xml_to_utf16le(&fs::read(&path)?)?;
    validate_task_xml_bytes(&expected, Some(name))?;
    if let Some(digest) = state.task_xml_sha256.get(name)
        && *digest != task_xml_digest(&expected)
    {
        bail!("计划任务 {name} 的 XML 备份已变化，已保留现场");
    }
    match query_task_xml(exec, name) {
        TaskQuery::NotFound => Ok(false),
        TaskQuery::Error(err) => bail!("{err}"),
        TaskQuery::Exists { raw_xml } => {
            if normalize_task_xml_to_utf16le(&raw_xml)? != expected {
                bail!("同名计划任务 {name} 的定义与备份不同，未覆盖现有任务");
            }
            Ok(true)
        }
    }
}

fn task_xml_indicates_disabled(raw: &[u8]) -> Option<bool> {
    let text = if let Ok(Some(s)) = decode_utf16_bom(raw) {
        s
    } else {
        decode_console_bytes(raw)
    };
    let lower = text.to_ascii_lowercase();
    if !lower.contains("<task") {
        return None;
    }
    let Some(settings_start) = lower.find("<settings") else {
        return Some(false);
    };
    let after_settings = &lower[settings_start..];
    let Some(open_end) = after_settings.find('>') else {
        return Some(false);
    };
    let body_start = settings_start + open_end + 1;
    let body = match lower[body_start..].find("</settings>") {
        Some(rel_end) => &lower[body_start..body_start + rel_end],
        None => &lower[body_start..],
    };
    let Some(enabled_start) = body.find("<enabled") else {
        return Some(false);
    };
    let after_enabled = &body[enabled_start..];
    let Some(enabled_gt) = after_enabled.find('>') else {
        return Some(false);
    };
    let val_start = enabled_start + enabled_gt + 1;
    let val = body[val_start..]
        .find("</enabled>")
        .map(|rel_end| body[val_start..val_start + rel_end].trim())
        .unwrap_or("");
    Some(val == "false")
}

#[cfg(windows)]
fn query_ifeo_debugger_reg(exe: &str) -> Result<Option<String>> {
    use winreg::RegKey;
    use winreg::enums::*;

    validate_safe_exe_name(exe)?;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let subkey = format!(r"{IFEO_BASE_KEY}\{exe}");
    match hklm.open_subkey_with_flags(&subkey, KEY_READ) {
        Ok(key) => match key.get_value::<String, _>("Debugger") {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(windows))]
fn query_ifeo_debugger_reg(_exe: &str) -> Result<Option<String>> {
    Ok(None)
}

#[cfg(windows)]
fn set_ifeo_debugger_reg(exe: &str, debugger: Option<&str>) -> Result<bool> {
    use winreg::RegKey;
    use winreg::enums::*;

    validate_safe_exe_name(exe)?;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let subkey = format!(r"{IFEO_BASE_KEY}\{exe}");
    if let Some(val) = debugger {
        let (key, _) = hklm.create_subkey(&subkey)?;
        key.set_value("Debugger", &val.to_string())?;
        Ok(true)
    } else {
        match hklm.open_subkey_with_flags(&subkey, KEY_READ | KEY_WRITE) {
            Ok(key) => {
                let cur = match key.get_value::<String, _>("Debugger") {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                    Err(e) => return Err(e.into()),
                };
                if cur == IFEO_SILENT_STUB {
                    // 整键可能还包含由用户或产品配置的其他值。
                    key.delete_value("Debugger")?;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(not(windows))]
fn set_ifeo_debugger_reg(_exe: &str, _debugger: Option<&str>) -> Result<bool> {
    Ok(false)
}

fn find_map_ci(map: &BTreeMap<String, String>, key: &str) -> Option<String> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

#[cfg(windows)]
fn query_service_reg_key_os(svc: &str) -> Result<Option<ServiceRegInfo>> {
    use winreg::RegKey;
    use winreg::enums::*;

    validate_service_name_syntax(svc)?;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let subkey = format!(r"{SERVICES_REG_BASE_KEY}\{svc}");
    match hklm.open_subkey_with_flags(&subkey, KEY_READ) {
        Ok(key) => {
            let flag = |name: &str| -> Result<bool> {
                match key.get_value::<u32, _>(name) {
                    Ok(v) => Ok(v != 0),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                    Err(e) => Err(e).with_context(|| format!("读取服务 {svc} 的 {name} 失败")),
                }
            };
            let delete_flag = flag("DeleteFlag")?;
            let delayed = flag("DelayedAutostart")?;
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
                Ok(other) if delete_flag => {
                    let _ = other;
                    "demand".to_string()
                }
                Ok(other) => bail!("无法解析服务 {svc} 注册表 Start 值: {other}"),
                Err(_) if delete_flag => "demand".to_string(),
                Err(e) => {
                    return Err(e).with_context(|| format!("读取服务 {svc} 注册表 Start 值失败"));
                }
            };
            let depends_on = match key.get_value::<Vec<String>, _>("DependOnService") {
                Ok(deps) => deps,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(e).with_context(|| format!("读取服务 {svc} 依赖失败")),
            };
            Ok(Some(ServiceRegInfo {
                start_mode,
                delete_flag,
                depends_on,
            }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(windows))]
fn query_service_reg_key_os(_svc: &str) -> Result<Option<ServiceRegInfo>> {
    Ok(None)
}

#[cfg(windows)]
fn set_service_reg_start_mode_os(svc: &str, mode: &str) -> Result<()> {
    use winreg::RegKey;
    use winreg::enums::*;

    validate_safe_service_name(svc)?;
    validate_safe_start_mode(mode)?;
    let (start_dword, delayed): (u32, bool) = match mode {
        "boot" => (0, false),
        "system" => (1, false),
        "auto" => (2, false),
        "delayed-auto" => (2, true),
        "demand" => (3, false),
        "disabled" => (4, false),
        _ => unreachable!(),
    };
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let subkey = format!(r"{SERVICES_REG_BASE_KEY}\{svc}");
    let key = hklm
        .open_subkey_with_flags(&subkey, KEY_READ | KEY_WRITE)
        .with_context(|| format!("打开服务 {svc} 注册表键失败"))?;
    key.set_value("Start", &start_dword)
        .with_context(|| format!("写入服务 {svc} 注册表 Start={start_dword} 失败"))?;
    if delayed {
        key.set_value("DelayedAutostart", &1u32)
            .with_context(|| format!("写入服务 {svc} DelayedAutostart 失败"))?;
    } else {
        match key.delete_value("DelayedAutostart") {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("清理服务 {svc} DelayedAutostart 失败"));
            }
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_service_reg_start_mode_os(svc: &str, mode: &str) -> Result<()> {
    validate_safe_service_name(svc)?;
    validate_safe_start_mode(mode)?;
    Ok(())
}

#[cfg(windows)]
fn delete_service_reg_key_os(svc: &str) -> Result<()> {
    use winreg::RegKey;
    use winreg::enums::*;

    validate_safe_service_name(svc)?;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let services_root = hklm
        .open_subkey_with_flags(SERVICES_REG_BASE_KEY, KEY_READ | KEY_WRITE)
        .context("打开 Services 注册表根键失败")?;
    match services_root.delete_subkey_all(svc) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("删除服务 {svc} 注册表键失败")),
    }
}

#[cfg(not(windows))]
fn delete_service_reg_key_os(svc: &str) -> Result<()> {
    validate_safe_service_name(svc)?;
    Ok(())
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.iter().any(|x| x.eq_ignore_ascii_case(&item)) {
        list.push(item);
    }
}

fn remove_ci(list: &mut Vec<String>, target: &str) {
    list.retain(|x| !x.eq_ignore_ascii_case(target));
}

fn remove_map_ci(map: &mut BTreeMap<String, String>, target: &str) {
    let keys: Vec<String> = map
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(target))
        .cloned()
        .collect();
    for k in keys {
        map.remove(&k);
    }
}

fn clean_orphan_pending_delete_key(
    exec: &dyn SystemExecutor,
    svc: &str,
    logs: &mut Vec<String>,
) -> Result<()> {
    validate_safe_service_name(svc)?;
    exec.delete_service_reg_key(svc)?;
    match query_service_info(exec, svc) {
        ServiceQuery::NotFound => {
            logs.push(format!(
                "✓ [自愈] 已清理服务 {svc} 的孤儿待删注册表键（SCM=1060 且 DeleteFlag=1）"
            ));
            Ok(())
        }
        other => bail!("清理服务 {svc} 孤儿待删注册表键后状态仍异常: {other:?}"),
    }
}

/// 只有已看到写前导入意图或待重启记录，才能认领现有服务。
/// 返回 false 表示服务键确实不存在，可以重试导入。
fn confirm_service_import(
    state: &mut ServicePruneState,
    record: &ServiceRecord,
    exec: &dyn SystemExecutor,
    logs: &mut Vec<String>,
) -> Result<bool> {
    let name = &record.name;
    validate_safe_service_name(name)?;
    let (loaded, running, mode) = match query_service_info(exec, name) {
        ServiceQuery::NotFound => return Ok(false),
        ServiceQuery::Exists {
            start_mode,
            was_running,
        } => (true, was_running, start_mode),
        ServiceQuery::RegistryOnly { start_mode } => (false, false, start_mode),
        ServiceQuery::OrphanPendingDelete => {
            clean_orphan_pending_delete_key(exec, name, logs)?;
            remove_ci(&mut state.awaiting_reboot, name);
            push_unique(&mut state.deleted_services, name.clone());
            state.service_records.insert(name.clone(), record.clone());
            return Ok(false);
        }
        ServiceQuery::PendingDeleteInScm { .. } => bail!(
            "{name} 仍在 SCM 待删锁定中（可能有进程仍持有服务句柄），请彻底退出小米电脑管家或重启 Windows 后再还原"
        ),
        ServiceQuery::Error(err) => bail!("无法确认 {name} 的恢复结果: {err}"),
    };
    let key = exec
        .query_service_reg_key(name)?
        .context("恢复期间服务键消失")?;
    if key.delete_flag || key.start_mode != record.orig_start_mode || mode != key.start_mode {
        bail!("服务 {name} 仍在删除或启动配置已变化，保留备份与重试记录");
    }
    remove_ci(&mut state.deleted_services, name);
    state.service_records.insert(name.clone(), record.clone());
    if loaded {
        remove_ci(&mut state.awaiting_reboot, name);
        if record.was_running && !running {
            push_unique(&mut state.stopped_services, name.clone());
        } else {
            remove_ci(&mut state.stopped_services, name);
        }
        logs.push(format!(
            "✓ [还原] 已确认 SCM 加载服务 {name} 且启动类型正确"
        ));
    } else {
        push_unique(&mut state.awaiting_reboot, name.clone());
        remove_ci(&mut state.stopped_services, name);
        logs.push(format!(
            "• [还原] 服务 {name} 已写回注册表，请重启 Windows 后再次还原以核验"
        ));
    }
    Ok(true)
}

/// 进程异常中断重启后的写前日志对账：
/// 对每条未提交的 `PendingOp` 查询系统/磁盘真实状态，确认操作到底有没有生效，
/// 进而提交到状态集合（避免丢回滚记录）或清除已完成还原项（避免重复执行）。
fn reconcile_pending_ops(
    version_dir: &Path,
    state: &mut ServicePruneState,
    files_only: bool,
    exec: &dyn SystemExecutor,
    store: &dyn StateStore,
    logs: &mut Vec<String>,
    failures: &mut Vec<String>,
) -> Result<()> {
    if state.pending_ops.is_empty() {
        return Ok(());
    }
    let cross_version_blocked = check_cross_version_conflict(version_dir, state).is_err();
    let vault = backup::vault_root_for(version_dir);
    let ops = std::mem::take(&mut state.pending_ops);
    let mut still_pending = Vec::new();

    for op in ops {
        match op {
            PendingOp::StopService { ref service } if !files_only => {
                match query_service_info(exec, &service.name) {
                    ServiceQuery::Exists { was_running, .. } => {
                        if service.was_running && !was_running {
                            push_unique(&mut state.stopped_services, service.name.clone());
                            state
                                .service_records
                                .insert(service.name.clone(), service.clone());
                            logs.push(format!(
                                "• [崩溃对账] 检测到服务 {} 已被停止，已纳入回滚记录",
                                service.name
                            ));
                        }
                    }
                    ServiceQuery::NotFound
                    | ServiceQuery::PendingDeleteInScm { .. }
                    | ServiceQuery::OrphanPendingDelete
                    | ServiceQuery::RegistryOnly { .. } => {}
                    ServiceQuery::Error(e) => {
                        let msg =
                            format!("⚠ [崩溃对账失败] 查询服务 {} 状态失败: {e}", service.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            PendingOp::DisableService { ref service } if !files_only => {
                match query_service_info(exec, &service.name) {
                    ServiceQuery::Exists {
                        start_mode,
                        was_running,
                    } => {
                        if start_mode == "disabled" && service.orig_start_mode != "disabled" {
                            state
                                .disabled_services
                                .insert(service.name.clone(), service.orig_start_mode.clone());
                            state
                                .service_records
                                .insert(service.name.clone(), service.clone());
                            logs.push(format!(
                                "• [崩溃对账] 检测到服务 {} 已被禁用，已纳入回滚记录",
                                service.name
                            ));
                        }
                        if service.was_running && !was_running {
                            push_unique(&mut state.stopped_services, service.name.clone());
                            state
                                .service_records
                                .insert(service.name.clone(), service.clone());
                        }
                    }
                    ServiceQuery::RegistryOnly { start_mode } => {
                        if start_mode == "disabled" && service.orig_start_mode != "disabled" {
                            state
                                .disabled_services
                                .insert(service.name.clone(), service.orig_start_mode.clone());
                            state
                                .service_records
                                .insert(service.name.clone(), service.clone());
                            logs.push(format!(
                                "• [崩溃对账] 检测到待重启服务 {} 已通过注册表禁用，已纳入回滚记录",
                                service.name
                            ));
                        }
                    }
                    ServiceQuery::NotFound
                    | ServiceQuery::PendingDeleteInScm { .. }
                    | ServiceQuery::OrphanPendingDelete => {}
                    ServiceQuery::Error(e) => {
                        let msg =
                            format!("⚠ [崩溃对账失败] 查询服务 {} 状态失败: {e}", service.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            PendingOp::DeleteService { ref service } if !files_only => {
                match query_service_info(exec, &service.name) {
                    ServiceQuery::NotFound
                    | ServiceQuery::PendingDeleteInScm { .. }
                    | ServiceQuery::OrphanPendingDelete => {
                        remove_ci(&mut state.awaiting_reboot, &service.name);
                        push_unique(&mut state.deleted_services, service.name.clone());
                        if service.was_running {
                            push_unique(&mut state.stopped_services, service.name.clone());
                        }
                        state
                            .service_records
                            .insert(service.name.clone(), service.clone());
                        logs.push(format!(
                            "• [崩溃对账] 检测到服务 {} 已删除/待删，已纳入回滚记录",
                            service.name
                        ));
                    }
                    ServiceQuery::Exists { was_running, .. } => {
                        if service.was_running && !was_running {
                            push_unique(&mut state.stopped_services, service.name.clone());
                            state
                                .service_records
                                .insert(service.name.clone(), service.clone());
                        }
                    }
                    ServiceQuery::RegistryOnly { .. } => {}
                    ServiceQuery::Error(e) => {
                        let msg =
                            format!("⚠ [崩溃对账失败] 查询服务 {} 状态失败: {e}", service.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            PendingOp::DisableTask { ref task } if !files_only => {
                match query_task_xml(exec, &task.name) {
                    TaskQuery::Exists { raw_xml } => {
                        if task_xml_indicates_disabled(&raw_xml).unwrap_or(true) {
                            push_unique(&mut state.disabled_tasks, task.name.clone());
                            logs.push(format!(
                                "• [崩溃对账] 检测到计划任务 {} 已被禁用，已纳入回滚记录",
                                task.name
                            ));
                        }
                    }
                    TaskQuery::NotFound => {}
                    TaskQuery::Error(e) => {
                        let msg = format!("⚠ [崩溃对账失败] 查询计划任务 {} 失败: {e}", task.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            PendingOp::DeleteTask { ref task } if !files_only => {
                match check_task_definition(state, &vault, &task.name, exec) {
                    Ok(false) => {
                        push_unique(&mut state.deleted_tasks, task.name.clone());
                        logs.push(format!(
                            "• [崩溃对账] 检测到计划任务 {} 已被删除，已纳入回滚记录",
                            task.name
                        ));
                    }
                    Ok(true) => {}
                    Err(e) => {
                        let msg = format!("⚠ [崩溃对账失败] 查询计划任务 {} 失败: {e}", task.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            PendingOp::SetIfeo { ref exe } if !files_only => match exec.query_ifeo_debugger(exe) {
                Ok(Some(val)) if val == IFEO_SILENT_STUB => {
                    push_unique(&mut state.ifeo_blocked_exes, exe.clone());
                    logs.push(format!(
                        "• [崩溃对账] 检测到 IFEO 拦截 {exe} 已生效，已纳入回滚记录"
                    ));
                }
                Ok(cur) if cur == find_map_ci(&state.orig_ifeo_debuggers, exe) => {}
                Ok(_) => {
                    let msg = format!("⚠ [崩溃对账冲突] IFEO {exe} 已被外部修改，保留原始记录");
                    logs.push(msg.clone());
                    failures.push(msg);
                    still_pending.push(op);
                }
                Err(e) => {
                    let msg = format!("⚠ [崩溃对账失败] 查询 IFEO {exe} 失败: {e:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    still_pending.push(op);
                }
            },
            PendingOp::RenamePlugin { ref rel_path } if !cross_version_blocked => {
                if let Ok(orig) = backup::safe_join_under(version_dir, rel_path) {
                    let mut dis_os = orig.as_os_str().to_os_string();
                    dis_os.push(".disabled");
                    let dis = PathBuf::from(dis_os);
                    match (orig.try_exists()?, dis.try_exists()?) {
                        (true, true) => {
                            let msg = format!(
                                "⚠ [崩溃对账冲突] 插件 {rel_path} 与 .disabled 同时存在，已保留双方文件"
                            );
                            logs.push(msg.clone());
                            failures.push(msg);
                            still_pending.push(op);
                        }
                        (false, true) => {
                            push_unique(&mut state.renamed_disabled_files, rel_path.clone());
                            logs.push(format!("• [崩溃对账] 检测到插件 {rel_path} 已重命名为 .disabled，已纳入回滚"));
                        }
                        _ => {}
                    }
                }
            }
            PendingOp::MoveToVault {
                ref rel_path,
                is_old_version,
            } if !cross_version_blocked && (!is_old_version || !files_only) => {
                let pair_opt = if is_old_version {
                    backup::ensure_safe_single_name(rel_path)
                        .ok()
                        .and_then(|n| {
                            version_dir
                                .parent()
                                .map(|r| (r.join(&n), vault.join("old_versions").join(n)))
                        })
                } else {
                    match (
                        backup::safe_join_under(version_dir, rel_path),
                        backup::safe_join_under(&vault.join("files"), rel_path),
                    ) {
                        (Ok(s), Ok(v)) => Some((s, v)),
                        _ => None,
                    }
                };
                if let Some((src, vsrc)) = pair_opt {
                    match (src.exists(), vsrc.exists()) {
                        (true, true) => {
                            if backup::paths_equal_recursive(&src, &vsrc).unwrap_or(false) {
                                if is_old_version {
                                    push_unique(&mut state.vaulted_old_versions, rel_path.clone());
                                } else {
                                    push_unique(&mut state.vaulted_version_paths, rel_path.clone());
                                }
                                logs.push(format!(
                                    "• [崩溃对账] 检测到 {rel_path} 已复制到保险箱，已纳入回滚"
                                ));
                            } else {
                                let msg = format!(
                                    "⚠ [崩溃对账冲突] 原路径与保险箱均存在 {rel_path} 且内容不一致（疑似移入前存在旧备份），已保留双方数据未覆盖"
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                still_pending.push(op);
                            }
                        }
                        (false, true) => {
                            if is_old_version {
                                push_unique(&mut state.vaulted_old_versions, rel_path.clone());
                            } else {
                                push_unique(&mut state.vaulted_version_paths, rel_path.clone());
                            }
                            logs.push(format!(
                                "• [崩溃对账] 检测到 {rel_path} 已移入保险箱，已纳入回滚"
                            ));
                        }
                        _ => {}
                    }
                }
            }
            // --- Revert 侧未提交对账：确认已恢复即移除待还原项，防止重试重复执行 ---
            PendingOp::RevertServiceImport { ref service } if !files_only => {
                if let Err(e) = confirm_service_import(state, service, exec, logs) {
                    let msg = format!(
                        "⚠ [崩溃对账失败] 确认服务 {} 导入状态失败: {e:#}",
                        service.name
                    );
                    logs.push(msg.clone());
                    failures.push(msg);
                    still_pending.push(op);
                }
            }
            PendingOp::RevertServiceConfig { ref service } if !files_only => {
                match query_service_info(exec, &service.name) {
                    ServiceQuery::Exists { start_mode, .. }
                    | ServiceQuery::RegistryOnly { start_mode } => {
                        if start_mode == service.orig_start_mode {
                            remove_map_ci(&mut state.disabled_services, &service.name);
                            logs.push(format!(
                                "• [崩溃对账] 确认服务 {} 启动类型已恢复为 {}，跳过重复配置",
                                service.name, start_mode
                            ));
                        }
                    }
                    ServiceQuery::NotFound
                    | ServiceQuery::PendingDeleteInScm { .. }
                    | ServiceQuery::OrphanPendingDelete => {}
                    ServiceQuery::Error(e) => {
                        let msg = format!(
                            "⚠ [崩溃对账失败] 确认服务 {} 配置状态失败: {e}",
                            service.name
                        );
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            PendingOp::RevertServiceStart { ref service } if !files_only => {
                match query_service_info(exec, &service.name) {
                    ServiceQuery::Exists {
                        was_running: true, ..
                    } => {
                        remove_ci(&mut state.stopped_services, &service.name);
                        logs.push(format!(
                            "• [崩溃对账] 确认服务 {} 已恢复运行，跳过重复启动",
                            service.name
                        ));
                    }
                    ServiceQuery::Exists {
                        was_running: false, ..
                    }
                    | ServiceQuery::RegistryOnly { .. }
                    | ServiceQuery::NotFound
                    | ServiceQuery::PendingDeleteInScm { .. }
                    | ServiceQuery::OrphanPendingDelete => {}
                    ServiceQuery::Error(e) => {
                        let msg =
                            format!("⚠ [崩溃对账失败] 确认服务 {} 运行态失败: {e}", service.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            PendingOp::RevertTaskCreate { ref task } if !files_only => {
                match check_task_definition(state, &vault, &task.name, exec) {
                    Ok(true) => {
                        remove_ci(&mut state.deleted_tasks, &task.name);
                        logs.push(format!(
                            "• [崩溃对账] 确认计划任务 {} 已成功重建，跳过重复创建",
                            task.name
                        ));
                    }
                    Ok(false) => {}
                    Err(e) => {
                        let msg =
                            format!("⚠ [崩溃对账失败] 确认计划任务 {} 状态失败: {e}", task.name);
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            PendingOp::RevertTaskEnable { ref task } if !files_only => {
                match query_task_xml(exec, &task.name) {
                    TaskQuery::Exists { raw_xml } => {
                        if task_xml_indicates_disabled(&raw_xml) == Some(false) {
                            remove_ci(&mut state.disabled_tasks, &task.name);
                            logs.push(format!(
                                "• [崩溃对账] 确认计划任务 {} 已启用，跳过重复启用",
                                task.name
                            ));
                        }
                    }
                    TaskQuery::NotFound => {}
                    TaskQuery::Error(e) => {
                        let msg = format!(
                            "⚠ [崩溃对账失败] 确认计划任务 {} 启用态失败: {e}",
                            task.name
                        );
                        logs.push(msg.clone());
                        failures.push(msg);
                        still_pending.push(op);
                    }
                }
            }
            PendingOp::RevertIfeo { ref exe } if !files_only => match exec.query_ifeo_debugger(exe)
            {
                Ok(cur) if cur == find_map_ci(&state.orig_ifeo_debuggers, exe) => {
                    remove_ci(&mut state.ifeo_blocked_exes, exe);
                    remove_map_ci(&mut state.orig_ifeo_debuggers, exe);
                    logs.push(format!(
                        "• [崩溃对账] 确认 IFEO 拦截 {exe} 已移除，跳过重复操作"
                    ));
                }
                Ok(_) => {}
                Err(e) => {
                    let msg = format!("⚠ [崩溃对账失败] 确认 IFEO {exe} 状态失败: {e:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    still_pending.push(op);
                }
            },
            PendingOp::RevertPluginRename { ref rel_path } if !cross_version_blocked => {
                if let Ok(orig) = backup::safe_join_under(version_dir, rel_path) {
                    let mut dis_os = orig.as_os_str().to_os_string();
                    dis_os.push(".disabled");
                    if orig.exists() && !PathBuf::from(dis_os).exists() {
                        remove_ci(&mut state.renamed_disabled_files, rel_path);
                    }
                }
            }
            PendingOp::RevertVaultRestore {
                ref rel_path,
                is_old_version,
            } if !cross_version_blocked && (!is_old_version || !files_only) => {
                let pair = if is_old_version {
                    backup::ensure_safe_single_name(rel_path)
                        .ok()
                        .and_then(|n| {
                            version_dir
                                .parent()
                                .map(|r| (vault.join("old_versions").join(&n), r.join(&n)))
                        })
                } else {
                    match (
                        backup::safe_join_under(&vault.join("files"), rel_path),
                        backup::safe_join_under(version_dir, rel_path),
                    ) {
                        (Ok(v), Ok(d)) => Some((v, d)),
                        _ => None,
                    }
                };
                if let Some((vsrc, dst)) = pair
                    && dst.exists()
                    && !vsrc.exists()
                {
                    if is_old_version {
                        remove_ci(&mut state.vaulted_old_versions, rel_path);
                    } else {
                        remove_ci(&mut state.vaulted_version_paths, rel_path);
                    }
                }
            }
            // files_only 模式下跳过系统级 pending_op，原样保留待非 files_only 模式对账
            other => {
                still_pending.push(other);
            }
        }
    }

    state.pending_ops = still_pending;
    state.prune_unused_records();
    store.save(version_dir, state)?;
    Ok(())
}

fn export_and_validate_service_reg_backup(
    exec: &dyn SystemExecutor,
    vault: &Path,
    svc: &str,
    tag: &str,
    group_label: &str,
    pending_reboot_hint: bool,
) -> Result<std::result::Result<String, String>> {
    if exec
        .query_service_reg_key(svc)?
        .is_some_and(|r| r.delete_flag)
    {
        return Ok(Err(format!(
            "⚠ [{tag}] 服务 {svc} 注册表含有 DeleteFlag=1（待删态），已拒绝导出备份并跳过整组「{group_label}」"
        )));
    }

    backup::ensure_trusted_vault_dir(vault)?;
    let reg_dir = vault.join("services");
    backup::ensure_no_reparse_point(&reg_dir)?;
    fs::create_dir_all(&reg_dir)?;
    let reg_rel = format!("services/{svc}.reg");
    let reg_file = reg_dir.join(format!("{svc}.reg"));
    let tmp_reg = reg_dir.join(format!("{svc}.{}.tmp.reg", std::process::id()));
    backup::ensure_no_reparse_point(&reg_file)?;
    backup::ensure_no_reparse_point(&tmp_reg)?;
    let _ = fs::remove_file(&tmp_reg);

    let reg_key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{svc}");
    let tmp_reg_str = tmp_reg.to_string_lossy().to_string();
    let exp = exec.run(SystemTool::Reg, &["export", &reg_key, &tmp_reg_str, "/y"]);
    let scope_desc = if pending_reboot_hint {
        "待重启服务"
    } else {
        "服务"
    };
    let untouched_desc = if pending_reboot_hint {
        "未删/未移文件"
    } else {
        "未停服/未删/未移文件"
    };
    if !exp.ok {
        let _ = fs::remove_file(&tmp_reg);
        return Ok(Err(format!(
            "⚠ [{tag}] 导出{scope_desc} {svc} 注册表备份失败，已跳过整组「{group_label}」（{untouched_desc}）: {}",
            exp.combined_text()
        )));
    }
    if let Err(err) = validate_reg_backup_file(&tmp_reg, svc) {
        let _ = fs::remove_file(&tmp_reg);
        return Ok(Err(format!(
            "⚠ [{tag}] {scope_desc} {svc} 备份校验未通过，已跳过整组「{group_label}」（{untouched_desc}）: {err:#}"
        )));
    }
    let bytes = fs::read(&tmp_reg)
        .with_context(|| format!("读取暂存 .reg 备份失败: {}", tmp_reg.display()))?;
    let _ = fs::remove_file(&tmp_reg);
    backup::write_file_atomic(&reg_file, &bytes)?;
    Ok(Ok(reg_rel))
}

/// 应用 B1/B2 服务与组件精简。每次应用前先对账并复原历史状态，再按分组门禁与写前日志逐项执行。
#[cfg(test)]
pub(crate) fn apply(
    version_dir: &Path,
    older_version_dirs: &[PathBuf],
    cfg: &ServiceConfig,
    files_only: bool,
) -> Result<Vec<String>> {
    apply_with_runtime_ctx(
        version_dir,
        older_version_dirs,
        cfg,
        files_only,
        &ApplyRuntimeContext::default(),
    )
}

pub(crate) fn apply_with_runtime_ctx(
    version_dir: &Path,
    older_version_dirs: &[PathBuf],
    cfg: &ServiceConfig,
    files_only: bool,
    runtime_ctx: &ApplyRuntimeContext,
) -> Result<Vec<String>> {
    apply_with_io_and_ctx(
        version_dir,
        older_version_dirs,
        cfg,
        files_only,
        runtime_ctx,
        &RealSystemExecutor,
        &DiskStateStore,
    )
}

#[cfg(test)]
fn apply_with_io(
    version_dir: &Path,
    older_version_dirs: &[PathBuf],
    cfg: &ServiceConfig,
    files_only: bool,
    exec: &dyn SystemExecutor,
    store: &dyn StateStore,
) -> Result<Vec<String>> {
    apply_with_io_and_ctx(
        version_dir,
        older_version_dirs,
        cfg,
        files_only,
        &ApplyRuntimeContext::default(),
        exec,
        store,
    )
}

fn is_transient_sharing_err(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|ioe| matches!(ioe.raw_os_error(), Some(32) | Some(33)))
    })
}

fn move_to_vault_with_brief_retry(
    src: &Path,
    vdst: &Path,
    retry_transient: bool,
    exec: &dyn SystemExecutor,
) -> Result<bool> {
    let delays = if retry_transient {
        &[30u64, 60, 100, 150][..]
    } else {
        &[][..]
    };
    let mut attempt = 0usize;
    loop {
        match backup::move_to_vault(src, vdst) {
            Ok(moved) => return Ok(moved),
            Err(err)
                if attempt < delays.len()
                    && is_transient_sharing_err(&err)
                    && matches!(vdst.try_exists(), Ok(false)) =>
            {
                exec.sleep_ms(delays[attempt]);
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn apply_with_io_and_ctx(
    version_dir: &Path,
    older_version_dirs: &[PathBuf],
    cfg: &ServiceConfig,
    files_only: bool,
    runtime_ctx: &ApplyRuntimeContext,
    exec: &dyn SystemExecutor,
    store: &dyn StateStore,
) -> Result<Vec<String>> {
    let mut logs = Vec::new();
    let prev = revert_impl(version_dir, files_only, exec, store, false)?;
    if !prev.failures.is_empty() {
        bail!(
            "复原历史服务/任务状态时出现 {} 处失败，已保留剩余状态文件供重试，本次未执行新修改：\n{}",
            prev.failures.len(),
            prev.failures.join("\n")
        );
    }
    if !prev.logs.is_empty() {
        logs.push("• [B1/B2] 已先复原旧版服务配置，准备按新配置重新应用...".into());
    }

    let vault = backup::vault_root_for(version_dir);
    // 若以 files_only 执行，保留未被触碰的历史系统级服务/任务状态，防止误清空
    let mut state = prev.remaining;
    let mut failures: Vec<String> = Vec::new();

    for group in build_groups(cfg) {
        if group.mode == ServiceMode::Keep {
            continue;
        }
        let tag = match group.mode {
            ServiceMode::DisableB1 => "B1-逻辑禁用",
            ServiceMode::RemoveB2 => "B2-永久移除",
            ServiceMode::Keep => unreachable!(),
        };

        // 任何变更前先做白名单与路径静态校验
        for &svc in group.win_services {
            validate_safe_service_name(svc)?;
        }
        for &task in group.scheduled_tasks {
            validate_safe_task_name(task)?;
        }
        for &exe in group.ifeo_exes {
            validate_safe_exe_name(exe)?;
        }
        for &rel in group
            .b1_disable_files
            .iter()
            .chain(group.b2_remove_paths.iter())
        {
            if is_protected_rel_path(rel) {
                bail!("安全护栏触发：拒绝操作受保护核心文件 {rel}");
            }
            backup::ensure_safe_relative_path(rel)?;
        }

        match group.mode {
            ServiceMode::DisableB1 => {
                let mut group_ok = true;
                if !files_only {
                    // B1 预检：区分不存在、仅存在待重启注册表键与查询失败；任一查询失败则整组跳过
                    let mut queried_svcs: Vec<(ServiceRecord, bool, bool)> = Vec::new();
                    for &svc in group.win_services {
                        let pre_suspended = runtime_ctx
                            .originally_running_services
                            .contains(&svc.to_ascii_lowercase());
                        match query_service_info(exec, svc) {
                            ServiceQuery::Exists {
                                start_mode,
                                was_running,
                            } => {
                                let effective_was_running = was_running || pre_suspended;
                                if start_mode == "disabled" && !effective_was_running {
                                    logs.push(format!(
                                        "• [{tag}] 服务 {svc} 原本已禁用（保持原状，还原时不启用）"
                                    ));
                                } else {
                                    queried_svcs.push((
                                        ServiceRecord {
                                            name: svc.to_string(),
                                            orig_start_mode: start_mode,
                                            was_running: effective_was_running,
                                            reg_backup_rel: None,
                                        },
                                        false,
                                        was_running,
                                    ));
                                }
                            }
                            ServiceQuery::RegistryOnly { start_mode } => {
                                if start_mode == "disabled" {
                                    logs.push(format!(
                                        "• [{tag}] 待重启服务 {svc} 注册表原本已禁用（保持原状，还原时不启用）"
                                    ));
                                } else if let Some(previous) = state.service_records.get(svc) {
                                    // B2 → B1 时尚未重启，保留首次删除前的运行态和备份引用。
                                    queried_svcs.push((previous.clone(), true, false));
                                } else {
                                    queried_svcs.push((
                                        ServiceRecord {
                                            name: svc.to_string(),
                                            orig_start_mode: start_mode,
                                            was_running: false,
                                            reg_backup_rel: None,
                                        },
                                        true,
                                        false,
                                    ));
                                }
                            }
                            ServiceQuery::NotFound => {}
                            ServiceQuery::PendingDeleteInScm { .. } => {
                                let msg = format!(
                                    "⚠ [{tag}] 服务 {svc} 处于 SCM 待删锁定状态（请先彻底退出小米电脑管家或重启后再试），已跳过分组「{}」",
                                    group.label
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_ok = false;
                                break;
                            }
                            ServiceQuery::OrphanPendingDelete => {
                                let msg = format!(
                                    "⚠ [{tag}] 服务 {svc} 存在孤儿待删注册表键（SCM=1060 且 DeleteFlag=1），请先清理异常残留键或运行 recover-service-backup，已跳过分组「{}」",
                                    group.label
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_ok = false;
                                break;
                            }
                            ServiceQuery::Error(e) => {
                                let msg = format!(
                                    "⚠ [{tag}] 查询服务 {svc} 失败，已跳过分组「{}」: {e}",
                                    group.label
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_ok = false;
                                break;
                            }
                        }
                    }

                    let mut queried_tasks = Vec::new();
                    if group_ok {
                        for &task in group.scheduled_tasks {
                            match query_task_xml(exec, task) {
                                TaskQuery::Exists { raw_xml } => {
                                    if task_xml_indicates_disabled(&raw_xml) == Some(true) {
                                        logs.push(format!(
                                            "• [{tag}] 计划任务 {task} 原本已禁用（保持原状，还原时不启用）"
                                        ));
                                    } else {
                                        queried_tasks.push(TaskRecord {
                                            name: task.to_string(),
                                            xml_backup_rel: None,
                                        });
                                    }
                                }
                                TaskQuery::NotFound => {}
                                TaskQuery::Error(e) => {
                                    let msg = format!(
                                        "⚠ [{tag}] 查询计划任务 {task} 失败，已跳过分组「{}」: {e}",
                                        group.label
                                    );
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                    group_ok = false;
                                    break;
                                }
                            }
                        }
                    }

                    if !group_ok {
                        continue;
                    }

                    for (svc_rec, registry_only, still_running_now) in queried_svcs {
                        if still_running_now && !registry_only {
                            let op = PendingOp::StopService {
                                service: svc_rec.clone(),
                            };
                            begin_pending_op(version_dir, &mut state, store, op.clone())?;
                            let stop_res = exec.run(SystemTool::Sc, &["stop", &svc_rec.name]);
                            if stop_res.ok {
                                wait_service_stopped(exec, &svc_rec.name);
                            }
                            let stop_txt = stop_res.combined_text();
                            let ignorable_stop = stop_res.ok
                                || matches!(stop_res.exit_code, Some(1060) | Some(1062))
                                || stop_txt.contains("1062")
                                || stop_txt.contains("1060");
                            let post_stop = query_service_info(exec, &svc_rec.name);
                            if !ignorable_stop
                                || !matches!(
                                    post_stop,
                                    ServiceQuery::Exists {
                                        was_running: false,
                                        ..
                                    }
                                )
                            {
                                store.save(version_dir, &state)?;
                                let reason = if !ignorable_stop {
                                    stop_txt
                                } else {
                                    format!("停止命令后无法确认服务已停止: {post_stop:?}")
                                };
                                let msg =
                                    format!("⚠ [{tag}] 停止服务 {} 失败: {}", svc_rec.name, reason);
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_ok = false;
                                continue;
                            }
                            clear_pending_op(&mut state, &op);
                            push_unique(&mut state.stopped_services, svc_rec.name.clone());
                            state
                                .service_records
                                .insert(svc_rec.name.clone(), svc_rec.clone());
                            store.save(version_dir, &state)?;
                        } else if svc_rec.was_running && !registry_only {
                            // 服务已由本轮 SCM 临时停止，保留其原运行态记录供还原时重新启动。
                            push_unique(&mut state.stopped_services, svc_rec.name.clone());
                            state
                                .service_records
                                .insert(svc_rec.name.clone(), svc_rec.clone());
                            store.save(version_dir, &state)?;
                        }
                        let op = PendingOp::DisableService {
                            service: svc_rec.clone(),
                        };
                        begin_pending_op(version_dir, &mut state, store, op.clone())?;
                        let disable_res: Result<(), String> = if registry_only {
                            exec.set_service_reg_start_mode(&svc_rec.name, "disabled")
                                .map_err(|e| format!("{e:#}"))
                        } else {
                            let res = exec.run(
                                SystemTool::Sc,
                                &["config", &svc_rec.name, "start=", "disabled"],
                            );
                            if res.ok {
                                Ok(())
                            } else {
                                Err(res.combined_text())
                            }
                        };
                        match disable_res {
                            Ok(()) => {
                                clear_pending_op(&mut state, &op);
                                state
                                    .disabled_services
                                    .insert(svc_rec.name.clone(), svc_rec.orig_start_mode.clone());
                                state
                                    .service_records
                                    .insert(svc_rec.name.clone(), svc_rec.clone());
                                store.save(version_dir, &state)?;
                                if registry_only {
                                    logs.push(format!(
                                        "✓ [{tag}] 已通过注册表禁用待重启服务: {}",
                                        svc_rec.name
                                    ));
                                } else {
                                    logs.push(format!(
                                        "✓ [{tag}] 已停用并禁用服务: {}",
                                        svc_rec.name
                                    ));
                                }
                            }
                            Err(err_txt) => {
                                store.save(version_dir, &state)?;
                                let msg =
                                    format!("⚠ [{tag}] 禁用服务 {} 失败: {err_txt}", svc_rec.name);
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_ok = false;
                            }
                        }
                    }

                    for task_rec in queried_tasks {
                        let op = PendingOp::DisableTask {
                            task: task_rec.clone(),
                        };
                        begin_pending_op(version_dir, &mut state, store, op.clone())?;
                        let res = exec.run(
                            SystemTool::Schtasks,
                            &["/Change", "/TN", &task_rec.name, "/DISABLE"],
                        );
                        clear_pending_op(&mut state, &op);
                        if res.ok {
                            push_unique(&mut state.disabled_tasks, task_rec.name.clone());
                            store.save(version_dir, &state)?;
                            logs.push(format!("✓ [{tag}] 已禁用计划任务: {}", task_rec.name));
                        } else {
                            store.save(version_dir, &state)?;
                            let msg = format!(
                                "⚠ [{tag}] 禁用计划任务 {} 失败: {}",
                                task_rec.name,
                                res.combined_text()
                            );
                            logs.push(msg.clone());
                            failures.push(msg);
                            group_ok = false;
                        }
                    }

                    if group_ok {
                        for &exe in group.ifeo_exes {
                            let existing_dbg = match exec.query_ifeo_debugger(exe) {
                                Ok(v) => v,
                                Err(err) => {
                                    let msg = format!("⚠ [{tag}] 查询 IFEO {exe} 失败: {err:#}");
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                    continue;
                                }
                            };
                            if existing_dbg.as_deref() == Some(IFEO_SILENT_STUB) {
                                logs.push(format!(
                                    "• [{tag}] {exe} 已有相同 IFEO 配置，保留其原有归属"
                                ));
                                continue;
                            }
                            if let Some(ref prev_val) = existing_dbg {
                                state
                                    .orig_ifeo_debuggers
                                    .entry(exe.to_string())
                                    .or_insert_with(|| prev_val.clone());
                            }
                            let op = PendingOp::SetIfeo {
                                exe: exe.to_string(),
                            };
                            begin_pending_op(version_dir, &mut state, store, op.clone())?;
                            let res = exec.set_ifeo_debugger(exe, Some(IFEO_SILENT_STUB));
                            match res {
                                Ok(true) => {
                                    clear_pending_op(&mut state, &op);
                                    push_unique(&mut state.ifeo_blocked_exes, exe.to_string());
                                    store.save(version_dir, &state)?;
                                    logs.push(format!("✓ [{tag}] 已配置 IFEO 阻止拉起: {exe}"));
                                }
                                Ok(false) => {
                                    clear_pending_op(&mut state, &op);
                                    remove_map_ci(&mut state.orig_ifeo_debuggers, exe);
                                    store.save(version_dir, &state)?;
                                }
                                Err(err) => {
                                    store.save(version_dir, &state)?;
                                    let msg =
                                        format!("⚠ [{tag}] 配置 IFEO 拦截 {exe} 失败: {err:#}");
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                }
                            }
                        }
                    }
                }

                if group_ok {
                    let mut count = 0usize;
                    for &rel in group.b1_disable_files {
                        let src = backup::safe_join_under(version_dir, rel)?;
                        if src.try_exists()? {
                            backup::ensure_no_reparse_point(&src)?;
                            let mut dst_os = src.as_os_str().to_os_string();
                            dst_os.push(".disabled");
                            let dst = PathBuf::from(dst_os);
                            backup::ensure_no_reparse_point(&dst)?;
                            if dst.try_exists()? {
                                // 即使内容相同也不能将现有的第三方文件当成本轮创建的备份。
                                let msg = format!(
                                    "⚠ [{tag}] 停用插件 {rel} 失败：已有 .disabled 文件，已保留双方数据未覆盖"
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                continue;
                            }
                            if state.source_version.is_none() {
                                state.source_version = version_dir_name(version_dir);
                            }
                            let op = PendingOp::RenamePlugin {
                                rel_path: rel.to_string(),
                            };
                            begin_pending_op(version_dir, &mut state, store, op.clone())?;
                            let r = fs::rename(&src, &dst);
                            clear_pending_op(&mut state, &op);
                            match r {
                                Ok(()) => {
                                    push_unique(&mut state.renamed_disabled_files, rel.to_string());
                                    store.save(version_dir, &state)?;
                                    count += 1;
                                }
                                Err(err) => {
                                    state.prune_unused_records();
                                    store.save(version_dir, &state)?;
                                    let msg = format!("⚠ [{tag}] 停用插件 {rel} 失败: {err}");
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                }
                            }
                        }
                    }
                    if count > 0 {
                        logs.push(format!(
                            "✓ [{tag}] {}: 已停用 {count} 个动态插件",
                            group.label
                        ));
                    }
                }
            }
            ServiceMode::RemoveB2 => {
                // =========================================================================
                // Phase 1（零副作用预检 + 全组备份验证）：
                // 绝不在此阶段停止任何服务、删除任何任务或移动任何文件。
                // 任一查询失败或备份校验未通过 -> 整组中止！
                // =========================================================================
                let mut verified_services: Vec<(ServiceRecord, bool, bool)> = Vec::new();
                let mut verified_tasks: Vec<TaskRecord> = Vec::new();
                let mut group_precheck_ok = true;

                if !files_only {
                    for &svc in group.win_services {
                        let pre_suspended = runtime_ctx
                            .originally_running_services
                            .contains(&svc.to_ascii_lowercase());
                        match query_service_info(exec, svc) {
                            ServiceQuery::NotFound => {}
                            ServiceQuery::PendingDeleteInScm { .. } => {
                                let msg = format!(
                                    "⚠ [{tag}] 服务 {svc} 当前处于 SCM 待删锁定状态（请彻底退出小米电脑管家或重启后再试），已跳过整组「{}」",
                                    group.label
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_precheck_ok = false;
                                break;
                            }
                            ServiceQuery::OrphanPendingDelete => {
                                let msg = format!(
                                    "⚠ [{tag}] 服务 {svc} 存在孤儿待删注册表键（SCM=1060 且 DeleteFlag=1），请先清理异常残留键或运行 recover-service-backup，已跳过整组「{}」",
                                    group.label
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_precheck_ok = false;
                                break;
                            }
                            ServiceQuery::Error(e) => {
                                let msg = format!(
                                    "⚠ [{tag}] 查询服务 {svc} 失败，已跳过整组「{}」（本组未执行任何变更）: {e}",
                                    group.label
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_precheck_ok = false;
                                break;
                            }
                            ServiceQuery::Exists {
                                start_mode,
                                was_running,
                            } => {
                                let reg_rel = match export_and_validate_service_reg_backup(
                                    exec,
                                    &vault,
                                    svc,
                                    tag,
                                    group.label,
                                    false,
                                )? {
                                    Ok(rel) => rel,
                                    Err(msg) => {
                                        logs.push(msg.clone());
                                        failures.push(msg);
                                        group_precheck_ok = false;
                                        break;
                                    }
                                };

                                verified_services.push((
                                    ServiceRecord {
                                        name: svc.to_string(),
                                        orig_start_mode: start_mode,
                                        was_running: was_running || pre_suspended,
                                        reg_backup_rel: Some(reg_rel),
                                    },
                                    false,
                                    was_running,
                                ));
                            }
                            ServiceQuery::RegistryOnly { start_mode } => {
                                if exec
                                    .query_service_reg_key(svc)?
                                    .is_some_and(|r| r.delete_flag)
                                {
                                    let msg = format!(
                                        "⚠ [{tag}] 待重启服务 {svc} 注册表含有 DeleteFlag=1，已拒绝导出备份并跳过整组「{}」",
                                        group.label
                                    );
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                    group_precheck_ok = false;
                                    break;
                                }
                                let reg_file = vault.join("services").join(format!("{svc}.reg"));
                                backup::ensure_no_reparse_point(&reg_file)?;
                                if let Some(previous) = state.service_records.get(svc) {
                                    // 未重启再次应用时，不能用临时导入的服务覆盖唯一的原始备份。
                                    validate_reg_backup_file(&reg_file, svc)?;
                                    verified_services.push((previous.clone(), true, false));
                                    continue;
                                }
                                let reg_rel = match export_and_validate_service_reg_backup(
                                    exec,
                                    &vault,
                                    svc,
                                    tag,
                                    group.label,
                                    true,
                                )? {
                                    Ok(rel) => rel,
                                    Err(msg) => {
                                        logs.push(msg.clone());
                                        failures.push(msg);
                                        group_precheck_ok = false;
                                        break;
                                    }
                                };

                                verified_services.push((
                                    ServiceRecord {
                                        name: svc.to_string(),
                                        orig_start_mode: start_mode,
                                        was_running: false,
                                        reg_backup_rel: Some(reg_rel),
                                    },
                                    true,
                                    false,
                                ));
                            }
                        }
                    }

                    if group_precheck_ok {
                        for &task in group.scheduled_tasks {
                            match query_task_xml(exec, task) {
                                TaskQuery::NotFound => {}
                                TaskQuery::Error(e) => {
                                    let msg = format!(
                                        "⚠ [{tag}] 查询计划任务 {task} 失败，已跳过整组「{}」（本组未执行任何变更）: {e}",
                                        group.label
                                    );
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                    group_precheck_ok = false;
                                    break;
                                }
                                TaskQuery::Exists { raw_xml } => {
                                    backup::ensure_trusted_vault_dir(&vault)?;
                                    let task_dir = vault.join("tasks");
                                    backup::ensure_no_reparse_point(&task_dir)?;
                                    fs::create_dir_all(&task_dir)?;
                                    let xml_fn = task_xml_safe_filename(task)?;
                                    let xml_rel = format!("tasks/{xml_fn}");
                                    let xml_path = task_dir.join(&xml_fn);

                                    let normalized_xml = match normalize_task_xml_to_utf16le(
                                        &raw_xml,
                                    ) {
                                        Ok(bytes) => bytes,
                                        Err(err) => {
                                            let msg = format!(
                                                "⚠ [{tag}] 计划任务 {task} XML 备份规范化失败，已跳过整组「{}」: {err:#}",
                                                group.label
                                            );
                                            logs.push(msg.clone());
                                            failures.push(msg);
                                            group_precheck_ok = false;
                                            break;
                                        }
                                    };
                                    if let Err(err) =
                                        backup::write_file_atomic(&xml_path, &normalized_xml)
                                            .and_then(|_| {
                                                validate_task_xml_file(&xml_path, Some(task))
                                            })
                                    {
                                        let _ = fs::remove_file(&xml_path);
                                        let msg = format!(
                                            "⚠ [{tag}] 计划任务 {task} XML 写入或校验失败，已跳过整组「{}」: {err:#}",
                                            group.label
                                        );
                                        logs.push(msg.clone());
                                        failures.push(msg);
                                        group_precheck_ok = false;
                                        break;
                                    }

                                    state
                                        .task_xml_sha256
                                        .insert(task.into(), task_xml_digest(&normalized_xml));
                                    verified_tasks.push(TaskRecord {
                                        name: task.to_string(),
                                        xml_backup_rel: Some(xml_rel),
                                    });
                                }
                            }
                        }
                    }
                }

                if !group_precheck_ok {
                    continue;
                }

                // =========================================================================
                // Phase 2（写前日志 + 停服 + 删除 + 实际删除状态确认）：
                // 仅当全组服务与任务均确认已实际删除（非待删/失败）后，才允许移动同组文件。
                // =========================================================================
                let mut group_system_deleted_all = true;

                if !files_only {
                    for (svc_rec, registry_only, still_running_now) in verified_services {
                        if registry_only {
                            let del_op = PendingOp::DeleteService {
                                service: svc_rec.clone(),
                            };
                            begin_pending_op(version_dir, &mut state, store, del_op.clone())?;
                            let reg_del = exec.delete_service_reg_key(&svc_rec.name);
                            let post_q = query_service_info(exec, &svc_rec.name);
                            match (reg_del, post_q) {
                                (Ok(()), ServiceQuery::NotFound) => {
                                    clear_pending_op(&mut state, &del_op);
                                    remove_ci(&mut state.awaiting_reboot, &svc_rec.name);
                                    push_unique(&mut state.deleted_services, svc_rec.name.clone());
                                    state
                                        .service_records
                                        .insert(svc_rec.name.clone(), svc_rec.clone());
                                    store.save(version_dir, &state)?;
                                    logs.push(format!(
                                        "✓ [{tag}] 已备份并清理待重启注册表服务键: {}",
                                        svc_rec.name
                                    ));
                                }
                                (Err(err), _) => {
                                    // 删除可能已部分生效。保留意图与备份引用供下次对账。
                                    store.save(version_dir, &state)?;
                                    let msg = format!(
                                        "⚠ [{tag}] 清理待重启服务 {} 注册表键失败，已跳过同组文件移出: {err:#}",
                                        svc_rec.name
                                    );
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                    group_system_deleted_all = false;
                                }
                                (Ok(()), other) => {
                                    // 查询失败、待删均不是删除失败的证据，不能提前销账。
                                    store.save(version_dir, &state)?;
                                    let msg = format!(
                                        "⚠ [{tag}] 清理待重启服务 {} 注册表键后状态仍异常 ({other:?})，已跳过同组文件移出",
                                        svc_rec.name
                                    );
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                    group_system_deleted_all = false;
                                }
                            }
                            continue;
                        }

                        if still_running_now {
                            let stop_op = PendingOp::StopService {
                                service: svc_rec.clone(),
                            };
                            begin_pending_op(version_dir, &mut state, store, stop_op.clone())?;
                            let stop_res = exec.run(SystemTool::Sc, &["stop", &svc_rec.name]);
                            clear_pending_op(&mut state, &stop_op);
                            // 只要尝试过停服且服务原为运行态，均记录到 stopped_services 供失败回滚重拉
                            push_unique(&mut state.stopped_services, svc_rec.name.clone());
                            state
                                .service_records
                                .insert(svc_rec.name.clone(), svc_rec.clone());
                            store.save(version_dir, &state)?;
                            if stop_res.ok {
                                wait_service_stopped(exec, &svc_rec.name);
                            } else {
                                let txt = stop_res.combined_text();
                                // 1062 = 服务尚未启动
                                if stop_res.exit_code != Some(1062) && !txt.contains("1062") {
                                    logs.push(format!(
                                        "• [{tag}] 停止服务 {} 返回非零，将继续尝试删除并核实状态: {txt}",
                                        svc_rec.name
                                    ));
                                }
                            }
                        } else if svc_rec.was_running {
                            // 服务已由本轮 SCM 临时停止，保留其原运行态记录供失败或还原时重新启动。
                            push_unique(&mut state.stopped_services, svc_rec.name.clone());
                            state
                                .service_records
                                .insert(svc_rec.name.clone(), svc_rec.clone());
                            store.save(version_dir, &state)?;
                        }

                        let del_op = PendingOp::DeleteService {
                            service: svc_rec.clone(),
                        };
                        begin_pending_op(version_dir, &mut state, store, del_op.clone())?;
                        let del = exec.run(SystemTool::Sc, &["delete", &svc_rec.name]);
                        let del_msg = del.combined_text();
                        let post_q = wait_service_deleted(exec, &svc_rec.name, del.ok);
                        if !matches!(post_q, ServiceQuery::Error(_)) {
                            clear_pending_op(&mut state, &del_op);
                        }

                        match post_q {
                            ServiceQuery::NotFound => {
                                push_unique(&mut state.deleted_services, svc_rec.name.clone());
                                state
                                    .service_records
                                    .insert(svc_rec.name.clone(), svc_rec.clone());
                                store.save(version_dir, &state)?;
                                logs.push(format!(
                                    "✓ [{tag}] 已备份并确认永久卸载服务: {}",
                                    svc_rec.name
                                ));
                            }
                            ServiceQuery::PendingDeleteInScm { .. } => {
                                push_unique(&mut state.deleted_services, svc_rec.name.clone());
                                state
                                    .service_records
                                    .insert(svc_rec.name.clone(), svc_rec.clone());
                                store.save(version_dir, &state)?;
                                let msg = format!(
                                    "⚠ [{tag}] 服务 {} 仍处于 SCM 待删锁定中（可能有进程仍持有服务句柄，请彻底退出小米电脑管家或重启），已记录回滚信息并跳过同组文件移出",
                                    svc_rec.name
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_system_deleted_all = false;
                            }
                            ServiceQuery::OrphanPendingDelete => {
                                match clean_orphan_pending_delete_key(
                                    exec,
                                    &svc_rec.name,
                                    &mut logs,
                                ) {
                                    Ok(()) => {
                                        push_unique(
                                            &mut state.deleted_services,
                                            svc_rec.name.clone(),
                                        );
                                        state
                                            .service_records
                                            .insert(svc_rec.name.clone(), svc_rec.clone());
                                        store.save(version_dir, &state)?;
                                        logs.push(format!(
                                            "✓ [{tag}] 已备份并确认永久卸载服务（已同步清理孤儿键）: {}",
                                            svc_rec.name
                                        ));
                                    }
                                    Err(err) => {
                                        push_unique(
                                            &mut state.deleted_services,
                                            svc_rec.name.clone(),
                                        );
                                        state
                                            .service_records
                                            .insert(svc_rec.name.clone(), svc_rec.clone());
                                        store.save(version_dir, &state)?;
                                        let msg = format!(
                                            "⚠ [{tag}] 清理服务 {} 孤儿待删注册表键失败，已记录回滚信息并跳过同组文件移出: {err:#}",
                                            svc_rec.name
                                        );
                                        logs.push(msg.clone());
                                        failures.push(msg);
                                        group_system_deleted_all = false;
                                    }
                                }
                            }
                            ServiceQuery::Exists { .. } | ServiceQuery::RegistryOnly { .. } => {
                                if del.ok || del.exit_code == Some(1072) || del_msg.contains("1072")
                                {
                                    // Windows DeleteService 返回成功但句柄仍被占用 -> 标记待删，仍视为未实际删除
                                    push_unique(&mut state.deleted_services, svc_rec.name.clone());
                                    state
                                        .service_records
                                        .insert(svc_rec.name.clone(), svc_rec.clone());
                                    store.save(version_dir, &state)?;
                                    let msg = format!(
                                        "⚠ [{tag}] 服务 {} 删除后仍处于待删占用状态，已保留回滚记录并跳过同组文件移出",
                                        svc_rec.name
                                    );
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                } else {
                                    // 删除失败：已停服务的原运行状态保留在 stopped_services/service_records 中供回滚
                                    store.save(version_dir, &state)?;
                                    let msg = format!(
                                        "⚠ [{tag}] 删除服务 {} 失败，已保留已停服回滚记录并跳过同组文件移出: {del_msg}",
                                        svc_rec.name
                                    );
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                }
                                group_system_deleted_all = false;
                            }
                            ServiceQuery::Error(err) => {
                                store.save(version_dir, &state)?;
                                let msg = format!(
                                    "⚠ [{tag}] 无法确认服务 {} 删除后状态，已跳过同组文件移出: {err}",
                                    svc_rec.name
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_system_deleted_all = false;
                            }
                        }
                    }

                    for task_rec in verified_tasks {
                        match check_task_definition(&state, &vault, &task_rec.name, exec) {
                            Ok(true) => {}
                            Ok(false) => {
                                failures.push(format!(
                                    "⚠ [{tag}] 计划任务 {} 在备份后消失，已跳过同组文件移出",
                                    task_rec.name
                                ));
                                group_system_deleted_all = false;
                                continue;
                            }
                            Err(err) => {
                                failures.push(format!(
                                    "⚠ [{tag}] 删除前核验计划任务 {} 失败: {err:#}",
                                    task_rec.name
                                ));
                                group_system_deleted_all = false;
                                continue;
                            }
                        }
                        let del_op = PendingOp::DeleteTask {
                            task: task_rec.clone(),
                        };
                        begin_pending_op(version_dir, &mut state, store, del_op.clone())?;
                        let del = exec.run(
                            SystemTool::Schtasks,
                            &["/Delete", "/TN", &task_rec.name, "/F"],
                        );
                        let post_q = query_task_xml(exec, &task_rec.name);
                        match post_q {
                            TaskQuery::NotFound => {
                                clear_pending_op(&mut state, &del_op);
                                push_unique(&mut state.deleted_tasks, task_rec.name.clone());
                                store.save(version_dir, &state)?;
                                logs.push(format!(
                                    "✓ [{tag}] 已备份并确认永久删除计划任务: {}",
                                    task_rec.name
                                ));
                            }
                            TaskQuery::Exists { .. } => {
                                store.save(version_dir, &state)?;
                                let msg = format!(
                                    "⚠ [{tag}] 删除计划任务 {} 后仍存在（跳过同组文件移出）: {}",
                                    task_rec.name,
                                    del.combined_text()
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_system_deleted_all = false;
                            }
                            TaskQuery::Error(err) => {
                                store.save(version_dir, &state)?;
                                let msg = format!(
                                    "⚠ [{tag}] 无法确认计划任务 {} 删除后状态，已跳过同组文件移出: {err}",
                                    task_rec.name
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                                group_system_deleted_all = false;
                            }
                        }
                    }
                }

                if !group_system_deleted_all {
                    logs.push(format!(
                        "• [{tag}] 分组「{}」存在未确认完全删除的服务/任务，同组驱动与文件保持原位未动",
                        group.label
                    ));
                    continue;
                }

                // 跳过不可逆 pnputil 驱动包卸载（待后续纳入 oem#.inf 导出与验证重装回滚）
                if !files_only && !group.driver_infs.is_empty() {
                    logs.push(format!(
                        "• [{tag}] 分组「{}」已保留驱动存储中的安装包，跳过不可逆卸载",
                        group.label
                    ));
                }

                // 确认同组服务与任务均已彻底删除，按写前日志逐项移入隔离保险箱
                // 注意：OSD B2 清单先处理 OSDLauncher.exe 再处理 OSDUtility.exe；
                // 1. 若移出 OSDLauncher.exe 失败或该文件仍存在于目录中，必须跳过 OSDUtility.exe 并报错；
                // 2. 在显式 kill-all 模式下，成功移走 OSDLauncher.exe 后，带全量 SCM 排除集仅精准终止根目录
                //    `OSDUtility.exe`，并在移动前确认重拉已彻底终止；若失败/受保护/仍运行则不得继续或报成功，
                //    同时保留已入库项的可还原记录。
                let mut count = 0usize;
                let mut osd_launcher_failed = false;
                let retry_transient_move = !files_only && runtime_ctx.kill_all_in_version_dir;
                for &rel in group.b2_remove_paths {
                    let src = backup::safe_join_under(version_dir, rel)?;
                    if rel.eq_ignore_ascii_case("OSDUtility.exe") {
                        let launcher_still_present =
                            backup::safe_join_under(version_dir, "OSDLauncher.exe")?
                                .try_exists()?;
                        if osd_launcher_failed || launcher_still_present {
                            if src.exists() {
                                let msg = format!(
                                    "⚠ [{tag}] 因移出 OSDLauncher.exe 失败或仍存在，已跳过移出 OSDUtility.exe（避免外部重拉导致状态不一致，已保留可还原记录）"
                                );
                                logs.push(msg.clone());
                                failures.push(msg);
                            }
                            continue;
                        }
                    }
                    if src.exists() {
                        if retry_transient_move && rel.eq_ignore_ascii_case("OSDUtility.exe") {
                            match exec.terminate_osd_utility_in_dir(
                                version_dir,
                                &runtime_ctx.process_kill_exclusions,
                            ) {
                                Ok(rep) => {
                                    if !rep.terminated_pids.is_empty() {
                                        let pid_list = rep
                                            .terminated_pids
                                            .iter()
                                            .map(|p| p.to_string())
                                            .collect::<Vec<_>>()
                                            .join(", ");
                                        logs.push(format!(
                                            "• [{tag}] 已在移出 OSDLauncher.exe 后精准结束根目录 OSDUtility.exe (PID: {pid_list})"
                                        ));
                                    }
                                    if !rep.is_fully_stopped() {
                                        let mut reasons = Vec::new();
                                        if !rep.skipped_protected.is_empty() {
                                            reasons.push(format!(
                                                "受 SCM 排除集保护跳过: {}",
                                                rep.skipped_protected.join("；")
                                            ));
                                        }
                                        if !rep.errors.is_empty() {
                                            reasons.push(format!(
                                                "终止错误: {}",
                                                rep.errors.join("；")
                                            ));
                                        }
                                        if !rep.still_running_pids.is_empty() {
                                            let pids = rep
                                                .still_running_pids
                                                .iter()
                                                .map(|p| p.to_string())
                                                .collect::<Vec<_>>()
                                                .join(", ");
                                            reasons.push(format!(
                                                "复检仍有根目录 OSDUtility.exe 运行 (PID: {pids})"
                                            ));
                                        }
                                        let msg = format!(
                                            "⚠ [{tag}] 移出 OSDLauncher.exe 后未能确认根目录 OSDUtility.exe 已停止，已中止移出 OSDUtility.exe 并保留可还原记录（{}）",
                                            reasons.join("；")
                                        );
                                        logs.push(msg.clone());
                                        failures.push(msg);
                                        continue;
                                    }
                                }
                                Err(err) => {
                                    let msg = format!(
                                        "⚠ [{tag}] 移出 OSDLauncher.exe 后终止根目录 OSDUtility.exe 失败，已中止移出 OSDUtility.exe 并保留可还原记录: {err:#}"
                                    );
                                    logs.push(msg.clone());
                                    failures.push(msg);
                                    continue;
                                }
                            }
                        }
                        backup::ensure_trusted_vault_dir(&vault)?;
                        let vdst = backup::safe_join_under(&vault.join("files"), rel)?;
                        if state.source_version.is_none() {
                            state.source_version = version_dir_name(version_dir);
                        }
                        let op = PendingOp::MoveToVault {
                            rel_path: rel.to_string(),
                            is_old_version: false,
                        };
                        begin_pending_op(version_dir, &mut state, store, op.clone())?;
                        let mv =
                            move_to_vault_with_brief_retry(&src, &vdst, retry_transient_move, exec);
                        match mv {
                            Ok(true) => {
                                clear_pending_op(&mut state, &op);
                                push_unique(&mut state.vaulted_version_paths, rel.to_string());
                                remove_ci(&mut state.purged_version_paths, rel);
                                store.save(version_dir, &state)?;
                                count += 1;
                                if rel.eq_ignore_ascii_case("OSDLauncher.exe")
                                    && src.try_exists()?
                                {
                                    osd_launcher_failed = true;
                                }
                            }
                            Ok(false) => {
                                clear_pending_op(&mut state, &op);
                                state.prune_unused_records();
                                store.save(version_dir, &state)?;
                            }
                            Err(err) => {
                                if rel.eq_ignore_ascii_case("OSDLauncher.exe") {
                                    osd_launcher_failed = true;
                                }
                                // 仅当确认保险箱侧未产生目标文件/目录时才清除 WAL；若保险箱侧存在残留或无法确认，必须保留 PendingOp::MoveToVault。
                                if matches!(vdst.try_exists(), Ok(false)) {
                                    clear_pending_op(&mut state, &op);
                                    state.prune_unused_records();
                                }
                                store.save(version_dir, &state)?;
                                let msg = format!("⚠ [{tag}] 移出组件 {rel} 失败: {err:#}");
                                logs.push(msg.clone());
                                failures.push(msg);
                            }
                        }
                    }
                }
                if count > 0 {
                    logs.push(format!(
                        "✓ [{tag}] {}: 已移除 {count} 项组件/残留（保险箱已留档支持一键还原）",
                        group.label
                    ));
                }
            }
            ServiceMode::Keep => {}
        }
    }

    // 只处理显式授权的、同属已核实安装根的旧版本。禁止通过复扫扩大范围。
    if !files_only && cfg.disk_cleanup == ServiceMode::RemoveB2 {
        for old_dir in older_version_dirs {
            crate::infra::process::verify_older_version(version_dir, old_dir)?;
            if let Some(name) = old_dir.file_name().and_then(|n| n.to_str()) {
                backup::ensure_safe_single_name(name)?;
                backup::ensure_trusted_vault_dir(&vault)?;
                let vdst = backup::safe_join_under(&vault.join("old_versions"), name)?;
                state.source_version = version_dir_name(version_dir);
                let op = PendingOp::MoveToVault {
                    rel_path: name.to_string(),
                    is_old_version: true,
                };
                begin_pending_op(version_dir, &mut state, store, op.clone())?;
                let mv = backup::move_to_vault(old_dir, &vdst);
                match mv {
                    Ok(true) => {
                        clear_pending_op(&mut state, &op);
                        push_unique(&mut state.vaulted_old_versions, name.to_string());
                        remove_ci(&mut state.purged_old_versions, name);
                        store.save(version_dir, &state)?;
                        logs.push(format!("✓ [B2-永久移除] 已移出旧版本残留目录: {name}"));
                    }
                    Ok(false) => {
                        clear_pending_op(&mut state, &op);
                        state.prune_unused_records();
                        store.save(version_dir, &state)?;
                    }
                    Err(err) => {
                        if matches!(vdst.try_exists(), Ok(false)) {
                            clear_pending_op(&mut state, &op);
                            state.prune_unused_records();
                        }
                        store.save(version_dir, &state)?;
                        let msg = format!("⚠ [B2-永久移除] 移出旧版本目录 {name} 失败: {err:#}");
                        logs.push(msg.clone());
                        failures.push(msg);
                    }
                }
            }
        }
    }

    state.prune_unused_records();
    store.save(version_dir, &state)?;

    if !failures.is_empty() {
        bail!(
            "部分服务/任务/文件操作失败（失败的 B2 分组未执行同组文件移出，请保留备份并核对状态后重试）：\n{}",
            failures.join("\n")
        );
    }

    Ok(logs)
}

/// 完整还原 B1/B2 对服务、计划任务、IFEO 和文件所做的全部操作。
/// 若有任意恢复项失败，将保留失败项于 `service_prune_state.json` 中供用户重试并返回错误。
#[cfg(test)]
fn revert(version_dir: &Path, files_only: bool) -> Result<Vec<String>> {
    let outcome = revert_detailed(version_dir, files_only)?;
    if !outcome.failures.is_empty() {
        bail!(
            "还原过程中有 {} 项失败，已保留剩余状态文件 ({} 项待重试)：\n{}",
            outcome.failures.len(),
            outcome.remaining.total_items(),
            outcome.failures.join("\n")
        );
    }
    Ok(outcome.logs)
}

pub(crate) fn revert_detailed(version_dir: &Path, files_only: bool) -> Result<RevertOutcome> {
    revert_with_io(
        version_dir,
        files_only,
        &RealSystemExecutor,
        &DiskStateStore,
    )
}

fn revert_with_io(
    version_dir: &Path,
    files_only: bool,
    exec: &dyn SystemExecutor,
    store: &dyn StateStore,
) -> Result<RevertOutcome> {
    revert_impl(version_dir, files_only, exec, store, !files_only)
}

fn revert_impl(
    version_dir: &Path,
    files_only: bool,
    exec: &dyn SystemExecutor,
    store: &dyn StateStore,
    restore_old: bool,
) -> Result<RevertOutcome> {
    let vault = backup::vault_root_for(version_dir);
    let state_path = state_file_path(&vault);
    if !state_path.is_file() {
        return Ok(RevertOutcome::default());
    }
    backup::ensure_no_reparse_point(&vault)?;

    let mut state = load_state_strict(&state_path)?;
    let mut logs = Vec::new();
    let mut failures = Vec::new();

    if let Err(msg) = check_cross_version_conflict(version_dir, &state) {
        logs.push(msg.clone());
        failures.push(msg);
        return Ok(RevertOutcome {
            logs,
            failures,
            remaining: state,
        });
    }

    // 0. 崩溃对账：先处理上次异常中断遗留的未提交 pending_ops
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
        return Ok(RevertOutcome {
            logs,
            failures,
            remaining: state,
        });
    }

    let cross_version_err = check_cross_version_conflict(version_dir, &state).err();
    if let Some(ref msg) = cross_version_err {
        logs.push(msg.clone());
        failures.push(msg.clone());
    }

    // 1. 恢复 B2 移入保险箱的文件（逐项写前日志 + 校验路径边界 + 确认恢复后提交；禁止跨版本恢复）
    if cross_version_err.is_none() {
        let mut vaulted_files = state.vaulted_version_paths.clone();
        // 先还原 OSDUtility.exe 再还原 OSDLauncher.exe，避免 MiDeviceService 检测到 OSDLauncher 后 5ms 竞态；
        // 若配对的 OSDUtility.exe 恢复失败，绝不先恢复 OSDLauncher.exe（保留保险箱备份供重试）。
        vaulted_files.sort_by_key(|rel| {
            let norm = rel.replace('/', "\\");
            if norm.eq_ignore_ascii_case("OSDUtility.exe") {
                0u8
            } else if norm.eq_ignore_ascii_case("OSDLauncher.exe") {
                2u8
            } else {
                1u8
            }
        });
        let mut osd_utility_restore_failed = false;
        for rel in vaulted_files {
            let is_osd_utility = rel
                .replace('/', "\\")
                .eq_ignore_ascii_case("OSDUtility.exe");
            let is_osd_launcher = rel
                .replace('/', "\\")
                .eq_ignore_ascii_case("OSDLauncher.exe");
            if is_osd_launcher && osd_utility_restore_failed {
                let msg = "⚠ [还原跳过] 因配对的 OSDUtility.exe 恢复失败，已暂缓恢复 OSDLauncher.exe 并保留其保险箱备份以供重试".to_string();
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            let (vsrc, dst) = match (
                backup::safe_join_under(&vault.join("files"), &rel),
                backup::safe_join_under(version_dir, &rel),
            ) {
                (Ok(v), Ok(d)) => (v, d),
                (Err(err), _) | (_, Err(err)) => {
                    if is_osd_utility {
                        osd_utility_restore_failed = true;
                    }
                    let msg = format!("⚠ [还原拦截] 非法文件还原路径 {rel}: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    continue;
                }
            };
            if !vsrc.exists() && dst.exists() {
                remove_ci(&mut state.vaulted_version_paths, &rel);
                store.save(version_dir, &state)?;
                logs.push(format!("• [还原] 目标文件已存在，跳过: {rel}"));
                continue;
            }
            if !vsrc.exists() {
                if is_osd_utility {
                    osd_utility_restore_failed = true;
                }
                let msg = format!("⚠ [还原失败] 保险箱中缺少备份文件（可能已清空保险箱）: {rel}");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }

            let op = PendingOp::RevertVaultRestore {
                rel_path: rel.clone(),
                is_old_version: false,
            };
            begin_pending_op(version_dir, &mut state, store, op.clone())?;
            let res = backup::restore_from_vault(&vsrc, &dst);
            match res {
                Ok(true) if dst.exists() => {
                    clear_pending_op(&mut state, &op);
                    remove_ci(&mut state.vaulted_version_paths, &rel);
                    store.save(version_dir, &state)?;
                    logs.push(format!("✓ [还原] 已恢复文件: {rel}"));
                }
                Ok(_) => {
                    if is_osd_utility {
                        osd_utility_restore_failed = true;
                    }
                    if matches!(dst.try_exists(), Ok(false))
                        && matches!(vsrc.try_exists(), Ok(true))
                    {
                        clear_pending_op(&mut state, &op);
                    }
                    store.save(version_dir, &state)?;
                    let msg = format!("⚠ [还原失败] 文件 {rel} 恢复后未能确认存在");
                    logs.push(msg.clone());
                    failures.push(msg);
                }
                Err(err) => {
                    if is_osd_utility {
                        osd_utility_restore_failed = true;
                    }
                    if matches!(dst.try_exists(), Ok(false))
                        && matches!(vsrc.try_exists(), Ok(true))
                    {
                        clear_pending_op(&mut state, &op);
                    }
                    store.save(version_dir, &state)?;
                    let msg = format!("⚠ [还原失败] 恢复文件 {rel} 失败: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                }
            }
        }
    }

    // 切换配置和离线操作均保留隔离的旧版，仅显式完整还原才恢复。
    if restore_old
        && cross_version_err.is_none()
        && let Some(root) = version_dir.parent()
    {
        let old_dirs = state.vaulted_old_versions.clone();
        for old_name in old_dirs {
            let safe_name = match backup::ensure_safe_single_name(&old_name) {
                Ok(n) => n,
                Err(err) => {
                    let msg = format!("⚠ [还原拦截] 非法旧版本目录名 {old_name}: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    continue;
                }
            };
            let vsrc = backup::safe_join_under(&vault.join("old_versions"), &old_name)?;
            let dst = root.join(&safe_name);
            if !vsrc.exists() && dst.exists() {
                remove_ci(&mut state.vaulted_old_versions, &old_name);
                store.save(version_dir, &state)?;
                continue;
            }
            if !vsrc.exists() {
                let msg = format!("⚠ [还原失败] 保险箱中缺少旧版本目录备份: {old_name}");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            let op = PendingOp::RevertVaultRestore {
                rel_path: old_name.clone(),
                is_old_version: true,
            };
            begin_pending_op(version_dir, &mut state, store, op.clone())?;
            let res = backup::restore_from_vault(&vsrc, &dst);
            match res {
                Ok(true) if dst.exists() => {
                    clear_pending_op(&mut state, &op);
                    remove_ci(&mut state.vaulted_old_versions, &old_name);
                    store.save(version_dir, &state)?;
                    logs.push(format!("✓ [还原] 已恢复旧版本目录: {old_name}"));
                }
                Ok(_) => {
                    if matches!(dst.try_exists(), Ok(false))
                        && matches!(vsrc.try_exists(), Ok(true))
                    {
                        clear_pending_op(&mut state, &op);
                    }
                    store.save(version_dir, &state)?;
                    let msg = format!("⚠ [还原失败] 旧版本目录 {old_name} 恢复后未能确认存在");
                    logs.push(msg.clone());
                    failures.push(msg);
                }
                Err(err) => {
                    if matches!(dst.try_exists(), Ok(false))
                        && matches!(vsrc.try_exists(), Ok(true))
                    {
                        clear_pending_op(&mut state, &op);
                    }
                    store.save(version_dir, &state)?;
                    let msg = format!("⚠ [还原失败] 恢复旧版本目录 {old_name} 失败: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                }
            }
        }
    }

    // 3. 恢复 B1 `.disabled` 插件（受跨版本隔离保护）
    if cross_version_err.is_none() {
        let plugins = state.renamed_disabled_files.clone();
        for rel in plugins {
            let orig = match backup::safe_join_under(version_dir, &rel) {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("⚠ [还原拦截] 非法插件路径 {rel}: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    continue;
                }
            };
            let mut dis_os = orig.as_os_str().to_os_string();
            dis_os.push(".disabled");
            let dis = PathBuf::from(dis_os);
            if orig.try_exists()? && !dis.try_exists()? {
                remove_ci(&mut state.renamed_disabled_files, &rel);
                store.save(version_dir, &state)?;
                continue;
            }
            if !dis.try_exists()? {
                let msg = format!("⚠ [还原失败] 未找到 .disabled 插件文件: {rel}");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            backup::ensure_no_reparse_point(&dis)?;
            backup::ensure_no_reparse_point(&orig)?;
            if orig.try_exists()? {
                let msg = format!("⚠ [还原冲突] 插件 {rel} 与 .disabled 同时存在，已保留双方文件");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            let op = PendingOp::RevertPluginRename {
                rel_path: rel.clone(),
            };
            begin_pending_op(version_dir, &mut state, store, op.clone())?;
            let res = fs::rename(&dis, &orig).with_context(|| format!("重命名失败: {rel}"));
            clear_pending_op(&mut state, &op);
            match res {
                Ok(()) if orig.exists() => {
                    remove_ci(&mut state.renamed_disabled_files, &rel);
                    store.save(version_dir, &state)?;
                    logs.push(format!("✓ [还原] 已重新启用插件: {rel}"));
                }
                Ok(()) => {
                    store.save(version_dir, &state)?;
                    let msg = format!("⚠ [还原失败] 插件 {rel} 恢复后未能确认存在");
                    logs.push(msg.clone());
                    failures.push(msg);
                }
                Err(err) => {
                    store.save(version_dir, &state)?;
                    let msg = format!("⚠ [还原失败] 重新启用插件 {rel} 失败: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                }
            }
        }
    }

    if !files_only {
        // 4. 恢复或清除 IFEO 拦截（若被覆盖前原本存在自定义调试器则原样恢复）
        let ifeo_list = state.ifeo_blocked_exes.clone();
        for exe in ifeo_list {
            if let Err(err) = validate_safe_exe_name(&exe) {
                let msg = format!("⚠ [还原拦截] {err:#}");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            let orig_dbg = find_map_ci(&state.orig_ifeo_debuggers, &exe);
            let op = PendingOp::RevertIfeo { exe: exe.clone() };
            begin_pending_op(version_dir, &mut state, store, op.clone())?;
            let res = (|| -> Result<bool> {
                let cur = exec.query_ifeo_debugger(&exe)?;
                if cur == orig_dbg {
                    return Ok(false);
                }
                if cur.as_deref() != Some(IFEO_SILENT_STUB) {
                    bail!("IFEO 已被外部修改，保留当前设置和原值记录");
                }
                exec.set_ifeo_debugger(&exe, orig_dbg.as_deref())?;
                if exec.query_ifeo_debugger(&exe)? != orig_dbg {
                    bail!("无法确认原有 IFEO 配置已恢复");
                }
                Ok(true)
            })();
            match res {
                Ok(restored) => {
                    clear_pending_op(&mut state, &op);
                    remove_ci(&mut state.ifeo_blocked_exes, &exe);
                    remove_map_ci(&mut state.orig_ifeo_debuggers, &exe);
                    store.save(version_dir, &state)?;
                    if restored {
                        if orig_dbg.is_some() {
                            logs.push(format!("✓ [还原] 已恢复原有 IFEO 调试器配置: {exe}"));
                        } else {
                            logs.push(format!("✓ [还原] 已移除 IFEO 拦截: {exe}"));
                        }
                    }
                }
                Err(err) => {
                    store.save(version_dir, &state)?;
                    let msg = format!("⚠ [还原失败] 移除 IFEO 拦截 {exe} 失败: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                }
            }
        }

        // 5. 恢复 B1 禁用的服务
        let disabled_svcs: Vec<(String, String)> = state
            .disabled_services
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (svc, orig_mode) in disabled_svcs {
            if let Err(err) =
                validate_safe_service_name(&svc).and_then(|_| validate_safe_start_mode(&orig_mode))
            {
                let msg = format!("⚠ [还原拦截] {err:#}");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            let svc_rec =
                state
                    .service_records
                    .get(&svc)
                    .cloned()
                    .unwrap_or_else(|| ServiceRecord {
                        name: svc.clone(),
                        orig_start_mode: orig_mode.clone(),
                        was_running: false,
                        reg_backup_rel: None,
                    });
            let op = PendingOp::RevertServiceConfig {
                service: svc_rec.clone(),
            };
            if svc_rec.name != svc || svc_rec.orig_start_mode != orig_mode {
                failures.push(format!(
                    "⚠ [还原冲突] 服务 {svc} 的原始配置记录不一致，未做修改"
                ));
                continue;
            }
            let registry_only = match query_service_info(exec, &svc) {
                ServiceQuery::Exists { start_mode, .. }
                | ServiceQuery::RegistryOnly { start_mode }
                    if start_mode == orig_mode =>
                {
                    remove_map_ci(&mut state.disabled_services, &svc);
                    store.save(version_dir, &state)?;
                    continue;
                }
                ServiceQuery::Exists { start_mode, .. } if start_mode == "disabled" => false,
                ServiceQuery::RegistryOnly { start_mode } if start_mode == "disabled" => true,
                current => {
                    failures.push(format!("⚠ [还原冲突] 不能确认服务 {svc} 仍处于本工具禁用的状态，已保留当前配置: {current:?}"));
                    continue;
                }
            };
            begin_pending_op(version_dir, &mut state, store, op.clone())?;
            let restore_res = if registry_only {
                exec.set_service_reg_start_mode(&svc, &orig_mode)
                    .map_err(|e| format!("{e:#}"))
            } else {
                let res = exec.run(SystemTool::Sc, &["config", &svc, "start=", &orig_mode]);
                res.ok.then_some(()).ok_or_else(|| res.combined_text())
            };
            let restore_res = restore_res.and_then(|()| match query_service_info(exec, &svc) {
                ServiceQuery::Exists { start_mode, .. }
                | ServiceQuery::RegistryOnly { start_mode }
                    if start_mode == orig_mode =>
                {
                    Ok(())
                }
                current => Err(format!("未能确认启动类型已恢复: {current:?}")),
            });
            match restore_res {
                Ok(()) => {
                    clear_pending_op(&mut state, &op);
                    remove_map_ci(&mut state.disabled_services, &svc);
                    store.save(version_dir, &state)?;
                    if registry_only {
                        logs.push(format!(
                            "✓ [还原] 已通过注册表恢复待重启服务启动类型: {svc} ({orig_mode})"
                        ));
                    } else {
                        logs.push(format!("✓ [还原] 已恢复服务启动类型: {svc} ({orig_mode})"));
                    }
                }
                Err(err_txt) => {
                    store.save(version_dir, &state)?;
                    let msg = format!("⚠ [还原失败] 恢复服务 {svc} ({orig_mode}) 失败: {err_txt}");
                    logs.push(msg.clone());
                    failures.push(msg);
                }
            }
        }

        // 6. 先核验此前导入、尚未重启的服务。切换 B1 时要等启动模式恢复后再核验。
        for svc in state.awaiting_reboot.clone() {
            if state.disabled_services.contains_key(&svc) {
                continue;
            }
            let Some(record) = state
                .service_records
                .get(&svc)
                .cloned()
                .filter(|rec| rec.name == svc)
            else {
                failures.push(format!("⚠ [还原失败] 缺少服务 {svc} 的待重启记录"));
                continue;
            };
            match confirm_service_import(&mut state, &record, exec, &mut logs) {
                Ok(true) => {}
                Ok(false) => {
                    // 重启后键不复存在，保留恢复依据并重新走严格导入流程。
                    remove_ci(&mut state.awaiting_reboot, &svc);
                    push_unique(&mut state.deleted_services, svc);
                }
                Err(err) => failures.push(format!("⚠ [还原失败] {err:#}")),
            }
        }
        let del_svcs = state.deleted_services.clone();
        for svc in del_svcs {
            if let Err(err) = validate_safe_service_name(&svc) {
                let msg = format!("⚠ [还原拦截] {err:#}");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            if state.pending_ops.iter().any(|op| {
                matches!(op,
                PendingOp::RevertServiceImport { service } if service.name == svc)
            }) {
                continue;
            }
            match query_service_info(exec, &svc) {
                ServiceQuery::NotFound => {}
                ServiceQuery::OrphanPendingDelete => {
                    if let Err(err) = clean_orphan_pending_delete_key(exec, &svc, &mut logs) {
                        let msg = format!("⚠ [还原失败] {err:#}");
                        logs.push(msg.clone());
                        failures.push(msg);
                        continue;
                    }
                }
                ServiceQuery::PendingDeleteInScm { .. } => {
                    failures.push(format!(
                        "⚠ [还原等待] 服务 {svc} 仍在 SCM 待删锁定中（可能有进程仍持有服务句柄），请彻底退出小米电脑管家或重启 Windows 后再还原"
                    ));
                    continue;
                }
                ServiceQuery::Error(err) => {
                    failures.push(format!(
                        "⚠ [还原失败] 无法确认服务 {svc} 状态，未导入备份: {err}"
                    ));
                    continue;
                }
                _ => {
                    failures.push(format!(
                        "⚠ [还原冲突] 同名服务 {svc} 已存在，未覆盖现有配置"
                    ));
                    continue;
                }
            }
            let reg_file = backup::safe_join_under(&vault, &format!("services/{svc}.reg"))?;
            if !reg_file.is_file() {
                let msg = format!(
                    "⚠ [还原失败] 缺少服务注册表备份文件: {}",
                    reg_file.display()
                );
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            let backup_mode = match validated_reg_start_mode(&reg_file, &svc) {
                Ok(mode) => mode,
                Err(err) => {
                    let msg = format!("⚠ [还原失败] 服务 {svc} 的 .reg 备份安全校验失败: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    continue;
                }
            };
            let svc_rec =
                state
                    .service_records
                    .get(&svc)
                    .cloned()
                    .unwrap_or_else(|| ServiceRecord {
                        name: svc.clone(),
                        orig_start_mode: backup_mode.into(),
                        was_running: state
                            .stopped_services
                            .iter()
                            .any(|name| name.eq_ignore_ascii_case(&svc)),
                        reg_backup_rel: Some(format!("services/{svc}.reg")),
                    });
            let op = PendingOp::RevertServiceImport {
                service: svc_rec.clone(),
            };
            if svc_rec.name != svc || svc_rec.orig_start_mode != backup_mode {
                failures.push(format!(
                    "⚠ [还原冲突] 服务 {svc} 的原始记录无效，未导入备份"
                ));
                continue;
            }
            begin_pending_op(version_dir, &mut state, store, op.clone())?;
            let s = reg_file.to_string_lossy().to_string();
            let res = exec.run(SystemTool::Reg, &["import", &s]);
            if res.ok {
                match confirm_service_import(&mut state, &svc_rec, exec, &mut logs) {
                    Ok(true) => clear_pending_op(&mut state, &op),
                    Ok(false) => {
                        clear_pending_op(&mut state, &op);
                        failures.push(format!("⚠ [还原失败] 导入后仍找不到服务 {svc}"));
                    }
                    Err(err) => failures.push(format!("⚠ [还原失败] {err:#}")),
                }
                store.save(version_dir, &state)?;
            } else {
                clear_pending_op(&mut state, &op);
                store.save(version_dir, &state)?;
                let msg = format!(
                    "⚠ [还原失败] 导入服务注册表 {svc} 失败: {}",
                    res.combined_text()
                );
                logs.push(msg.clone());
                failures.push(msg);
            }
        }

        // 7. 恢复计划任务
        let dis_tasks = state.disabled_tasks.clone();
        for task in dis_tasks {
            if let Err(err) = validate_safe_task_name(&task) {
                let msg = format!("⚠ [还原拦截] {err:#}");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            let op = PendingOp::RevertTaskEnable {
                task: TaskRecord {
                    name: task.clone(),
                    xml_backup_rel: None,
                },
            };
            begin_pending_op(version_dir, &mut state, store, op.clone())?;
            let res = exec.run(SystemTool::Schtasks, &["/Change", "/TN", &task, "/ENABLE"]);
            clear_pending_op(&mut state, &op);
            if res.ok {
                remove_ci(&mut state.disabled_tasks, &task);
                store.save(version_dir, &state)?;
                logs.push(format!("✓ [还原] 已重新启用计划任务: {task}"));
            } else {
                store.save(version_dir, &state)?;
                let msg = format!(
                    "⚠ [还原失败] 重新启用计划任务 {task} 失败: {}",
                    res.combined_text()
                );
                logs.push(msg.clone());
                failures.push(msg);
            }
        }

        let del_tasks = state.deleted_tasks.clone();
        for task in del_tasks {
            if state.pending_ops.iter().any(|op| {
                matches!(op,
                PendingOp::RevertTaskCreate { task: rec } if rec.name == task)
            }) {
                continue;
            }
            let xml_fn = match task_xml_safe_filename(&task) {
                Ok(n) => n,
                Err(err) => {
                    let msg = format!("⚠ [还原拦截] {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    continue;
                }
            };
            let xml_path = backup::safe_join_under(&vault, &format!("tasks/{xml_fn}"))?;
            if !xml_path.is_file() {
                let msg = format!(
                    "⚠ [还原失败] 缺少计划任务 XML 备份文件: {}",
                    xml_path.display()
                );
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            match ensure_valid_task_xml_for_restore(&xml_path, &task) {
                Ok(true) => logs.push(format!(
                    "• [还原] 已自动修正旧版计划任务 XML 编码为标准 UTF-16LE: {task}"
                )),
                Ok(false) => {}
                Err(err) => {
                    let msg = format!("⚠ [还原失败] 计划任务 {task} XML 备份安全校验失败: {err:#}");
                    logs.push(msg.clone());
                    failures.push(msg);
                    continue;
                }
            }
            match check_task_definition(&state, &vault, &task, exec) {
                Ok(false) => {}
                Ok(true) => {
                    remove_ci(&mut state.deleted_tasks, &task);
                    store.save(version_dir, &state)?;
                    logs.push(format!("✓ [还原] 计划任务 {task} 已与备份一致，跳过重建"));
                    continue;
                }
                Err(err) => {
                    failures.push(format!("⚠ [还原冲突] 无法恢复计划任务 {task}: {err:#}"));
                    continue;
                }
            }
            let op = PendingOp::RevertTaskCreate {
                task: TaskRecord {
                    name: task.clone(),
                    xml_backup_rel: Some(format!("tasks/{xml_fn}")),
                },
            };
            begin_pending_op(version_dir, &mut state, store, op.clone())?;
            let x = xml_path.to_string_lossy().to_string();
            let res = exec.run(SystemTool::Schtasks, &["/Create", "/TN", &task, "/XML", &x]);
            match check_task_definition(&state, &vault, &task, exec) {
                Ok(true) => {
                    clear_pending_op(&mut state, &op);
                    remove_ci(&mut state.deleted_tasks, &task);
                    logs.push(format!("✓ [还原] 已重建并确认计划任务: {task}"));
                }
                Ok(false) => {
                    clear_pending_op(&mut state, &op);
                    failures.push(format!(
                        "⚠ [还原失败] 未找到重建的计划任务 {task}: {}",
                        res.combined_text()
                    ));
                }
                Err(err) => failures.push(format!(
                    "⚠ [还原失败] 核验重建的计划任务 {task} 失败: {err:#}"
                )),
            }
            store.save(version_dir, &state)?;
        }

        // 8. 恢复被本工具停止且原先处于运行态的服务
        let stopped = state.stopped_services.clone();
        for svc in stopped {
            if let Err(err) = validate_safe_service_name(&svc) {
                let msg = format!("⚠ [还原拦截] {err:#}");
                logs.push(msg.clone());
                failures.push(msg);
                continue;
            }
            // 配置仍未恢复或存在归属冲突时，禁止启动未知的服务。
            if state
                .deleted_services
                .iter()
                .chain(state.awaiting_reboot.iter())
                .chain(state.disabled_services.keys())
                .any(|s| s.eq_ignore_ascii_case(&svc))
            {
                continue;
            }
            let svc_rec =
                state
                    .service_records
                    .get(&svc)
                    .cloned()
                    .unwrap_or_else(|| ServiceRecord {
                        name: svc.clone(),
                        orig_start_mode: "auto".into(),
                        was_running: true,
                        reg_backup_rel: None,
                    });
            let op = PendingOp::RevertServiceStart {
                service: svc_rec.clone(),
            };
            match query_service_info(exec, &svc) {
                ServiceQuery::Exists {
                    was_running: true, ..
                } => {
                    remove_ci(&mut state.stopped_services, &svc);
                    store.save(version_dir, &state)?;
                    continue;
                }
                ServiceQuery::Exists { start_mode, .. }
                    if start_mode != "disabled"
                        && svc_rec.name == svc
                        && svc_rec.was_running
                        && (!state.service_records.contains_key(&svc)
                            || start_mode == svc_rec.orig_start_mode) => {}
                current => {
                    failures.push(format!(
                        "⚠ [还原冲突] 无法确认服务 {svc} 配置，未启动: {current:?}"
                    ));
                    continue;
                }
            }
            begin_pending_op(version_dir, &mut state, store, op.clone())?;
            let res = exec.run(SystemTool::Sc, &["start", &svc]);
            let txt = res.combined_text();
            clear_pending_op(&mut state, &op);

            if (res.ok || res.exit_code == Some(1056) || txt.contains("1056"))
                && matches!(
                    query_service_info(exec, &svc),
                    ServiceQuery::Exists {
                        was_running: true,
                        ..
                    }
                )
            {
                remove_ci(&mut state.stopped_services, &svc);
                store.save(version_dir, &state)?;
                logs.push(format!("✓ [还原] 已重新启动服务: {svc}"));
            } else {
                store.save(version_dir, &state)?;
                let msg = format!("⚠ [还原失败] 重新启动服务 {svc} 失败: {txt}");
                logs.push(msg.clone());
                failures.push(msg);
            }
        }
    }

    state.prune_unused_records();
    store.save(version_dir, &state)?;

    Ok(RevertOutcome {
        logs,
        failures,
        remaining: state,
    })
}

pub(crate) use purge::{
    execute as execute_purge, fingerprint as backup_fingerprint, measure as measure_backup,
};
mod upgrade;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoisonedBackupRecoveryMode {
    Drop,
    Rebuild,
}

fn rebuild_target_for_service(svc: &str) -> Option<(&'static str, &'static str)> {
    match svc {
        "handoff_service" => Some((
            r"MiSmartShare\handoff\handoff_svc.exe",
            "XiaoMi Handoff Service",
        )),
        "dist_service" => Some((r"MiSmartShare\dist_service.exe", "dist_service")),
        "DistributedService" => Some((
            r"MiSmartShare\DistributedService.exe",
            "XiaoMi Distributed Service",
        )),
        "MiPlayCastService" => Some((r"MiSmartShare\MiPlayCastService.exe", "MiPlayCastService")),
        "MAFSvr" => Some((r"MiSmartShare\MAFSvr.exe", "MAFSvr")),
        _ => None,
    }
}

fn next_poisoned_backup_path(reg_file: &Path) -> Result<PathBuf> {
    let parent = reg_file.parent().context("服务备份缺少父目录")?;
    let file_name = reg_file
        .file_name()
        .and_then(|n| n.to_str())
        .context("服务备份文件名无效")?;
    let first = parent.join(format!("{file_name}.poisoned.bak"));
    backup::ensure_no_reparse_point(&first)?;
    if !first.try_exists()? {
        return Ok(first);
    }
    for idx in 1..=999usize {
        let cand = parent.join(format!("{file_name}.poisoned.{idx}.bak"));
        backup::ensure_no_reparse_point(&cand)?;
        if !cand.try_exists()? {
            return Ok(cand);
        }
    }
    bail!("无法为毒备份生成隔离路径: {}", reg_file.display())
}

pub(crate) fn recover_poisoned_service_backups(
    version_dir: &Path,
    mode: PoisonedBackupRecoveryMode,
) -> Result<Vec<String>> {
    recover_poisoned_service_backups_with_io(
        version_dir,
        mode,
        &RealSystemExecutor,
        &DiskStateStore,
        &crate::infra::process::verify_publisher,
    )
}

fn recover_poisoned_service_backups_with_io(
    version_dir: &Path,
    mode: PoisonedBackupRecoveryMode,
    exec: &dyn SystemExecutor,
    store: &dyn StateStore,
    verify_exe: &dyn Fn(&Path) -> Result<()>,
) -> Result<Vec<String>> {
    let vault = backup::vault_root_for(version_dir);
    let state_path = state_file_path(&vault);
    if !state_path.is_file() {
        return Ok(vec!["• 未检测到保险箱服务状态文件，无需脱困处理。".into()]);
    }
    backup::ensure_no_reparse_point(&vault)?;
    let mut state = load_state_strict(&state_path)?;
    check_cross_version_conflict(version_dir, &state).map_err(anyhow::Error::msg)?;

    let mut candidates = Vec::new();
    for svc in &state.deleted_services {
        push_unique(&mut candidates, svc.clone());
    }
    for op in &state.pending_ops {
        if let PendingOp::RevertServiceImport { service } = op {
            push_unique(&mut candidates, service.name.clone());
        }
    }

    let mut logs = Vec::new();
    let mut recovered_count = 0usize;
    let groups = build_groups(&ServiceConfig::all_keep());

    for svc in candidates {
        validate_safe_service_name(&svc)?;
        let reg_file = backup::safe_join_under(&vault, &format!("services/{svc}.reg"))?;
        if !reg_file.is_file() {
            continue;
        }
        let parsed = parse_reg_backup(&reg_file, &svc)
            .with_context(|| format!("服务 {svc} 的 .reg 备份无法安全解析（已保留现场未改）"))?;
        if !parsed.delete_flag {
            continue;
        }

        if mode == PoisonedBackupRecoveryMode::Rebuild && rebuild_target_for_service(&svc).is_none()
        {
            if svc.eq_ignore_ascii_case("netfilter2") {
                bail!(
                    "内核驱动服务 {svc} 不支持自动重建，请改用 --mode drop 清理异常记录后通过小米电脑管家官方安装程序修复"
                );
            }
            bail!("服务 {svc} 不在可重建 Win32 服务白名单内，请改用 --mode drop");
        }

        let raw_current = query_service_info(exec, &svc);
        match &raw_current {
            ServiceQuery::PendingDeleteInScm { .. } => bail!(
                "服务 {svc} 仍在 SCM 待删锁定中（可能有进程仍持有服务句柄），请先彻底退出小米电脑管家或重启 Windows 后再执行脱困"
            ),
            ServiceQuery::Error(e) => bail!("查询服务 {svc} 状态失败: {e}"),
            ServiceQuery::RegistryOnly { .. } if mode == PoisonedBackupRecoveryMode::Rebuild => {
                bail!(
                    "服务 {svc} 注册表键已存在但尚未重启加载（RegistryOnly），请先重启后再重建或改用 --mode drop"
                );
            }
            _ => {}
        }

        // Rebuild 模式下在删除任何孤儿注册表键之前先核验目标程序存在性与签名，确保失败零副作用
        let validated_rebuild = if mode == PoisonedBackupRecoveryMode::Rebuild
            && matches!(
                raw_current,
                ServiceQuery::NotFound | ServiceQuery::OrphanPendingDelete
            ) {
            let (rel_exe, default_display) =
                rebuild_target_for_service(&svc).context("未找到服务重建目标定义")?;
            let exe_path = backup::safe_join_under(version_dir, rel_exe)?;
            if !exe_path.is_file() {
                bail!(
                    "无法重建服务 {svc}：缺少目标版本可执行文件 {}（若仍在保险箱中请先核对或改用 --mode drop）",
                    exe_path.display()
                );
            }
            backup::ensure_no_reparse_point(&exe_path)?;
            verify_exe(&exe_path)
                .with_context(|| format!("服务 {svc} 目标二进制发布者签名校验未通过"))?;
            let display_name = parsed
                .display_name
                .as_deref()
                .filter(|d| !d.is_empty() && !d.contains('"') && !d.chars().any(|c| c.is_control()))
                .unwrap_or(default_display)
                .to_string();
            Some((exe_path, display_name))
        } else {
            None
        };

        let current = match raw_current {
            ServiceQuery::OrphanPendingDelete => {
                clean_orphan_pending_delete_key(exec, &svc, &mut logs)?;
                ServiceQuery::NotFound
            }
            other => other,
        };

        match (mode, current) {
            (PoisonedBackupRecoveryMode::Rebuild, ServiceQuery::NotFound) => {
                let (exe_path, display_name) =
                    validated_rebuild.context("缺少已核验的服务重建参数")?;
                let bin_path_arg = format!("\"{}\"", exe_path.display());
                let create = exec.run(
                    SystemTool::Sc,
                    &[
                        "create",
                        &svc,
                        "binPath=",
                        &bin_path_arg,
                        "start=",
                        "auto",
                        "DisplayName=",
                        &display_name,
                    ],
                );
                if !create.ok {
                    bail!(
                        "重建服务 {svc} 失败 (code={:?}): {}",
                        create.exit_code,
                        create.combined_text()
                    );
                }
                match query_service_info(exec, &svc) {
                    ServiceQuery::Exists { .. } => {
                        logs.push(format!(
                            "✓ [脱困重建] 已通过已核验二进制重建服务 {svc}（start=auto）"
                        ));
                    }
                    other => bail!("重建服务 {svc} 后无法确认在 SCM 就绪: {other:?}"),
                }
            }
            (PoisonedBackupRecoveryMode::Rebuild, ServiceQuery::Exists { .. }) => {
                logs.push(format!("• [脱困] 服务 {svc} 当前已在 SCM 注册，跳过重建"));
            }
            (PoisonedBackupRecoveryMode::Rebuild, ServiceQuery::RegistryOnly { .. }) => {
                unreachable!()
            }
            (PoisonedBackupRecoveryMode::Drop, ServiceQuery::Exists { .. }) => {
                logs.push(format!(
                    "• [脱困] 检测到服务 {svc} 当前已存在于系统，保留现有服务并仅清理毒备份记录"
                ));
            }
            (PoisonedBackupRecoveryMode::Drop, ServiceQuery::RegistryOnly { .. }) => {
                logs.push(format!(
                    "• [脱困] 检测到服务 {svc} 存在待重启注册表键，保留现有注册表并清理毒备份记录"
                ));
            }
            (_, ServiceQuery::NotFound) => {}
            (
                _,
                ServiceQuery::PendingDeleteInScm { .. }
                | ServiceQuery::OrphanPendingDelete
                | ServiceQuery::Error(_),
            ) => unreachable!(),
        }

        let quarantine_path = next_poisoned_backup_path(&reg_file)?;
        fs::rename(&reg_file, &quarantine_path).with_context(|| {
            format!(
                "隔离毒备份文件失败: {} -> {}",
                reg_file.display(),
                quarantine_path.display()
            )
        })?;
        logs.push(format!(
            "✓ [脱困] 已隔离含 DeleteFlag=1 的毒备份: {} -> {}",
            reg_file.display(),
            quarantine_path.display()
        ));

        state.pending_ops.retain(|op| {
            !matches!(
                op,
                PendingOp::RevertServiceImport { service }
                    if service.name.eq_ignore_ascii_case(&svc)
            )
        });
        remove_ci(&mut state.deleted_services, &svc);
        remove_ci(&mut state.awaiting_reboot, &svc);
        remove_ci(&mut state.stopped_services, &svc);
        let rec_keys: Vec<String> = state
            .service_records
            .keys()
            .filter(|k| k.eq_ignore_ascii_case(&svc))
            .cloned()
            .collect();
        for k in rec_keys {
            state.service_records.remove(&k);
        }
        state.prune_unused_records();
        store.save(version_dir, &state)?;

        for group in &groups {
            if group
                .win_services
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&svc))
            {
                for &rel in group.b2_remove_paths {
                    let target = backup::safe_join_under(version_dir, rel)?;
                    if target.try_exists()? {
                        backup::reset_dacl_to_inherit_recursive(&target)?;
                        logs.push(format!("✓ [权限修复] 已重置目录/文件继承权限: {rel}"));
                    }
                }
            }
        }
        recovered_count += 1;
    }

    if recovered_count == 0 {
        logs.push("• 未在保险箱检测到含 DeleteFlag=1 的异常服务 .reg 备份，无需脱困处理。".into());
    } else {
        logs.push(format!(
            "★ 已完成 {recovered_count} 项异常服务备份脱困，现在可正常执行「还原修改」或重新「应用到本机」。"
        ));
    }
    Ok(logs)
}

pub(crate) use upgrade::{
    B1Residue, UpgradeAudit, check_upgrade_records, cleanup_upgrade_b1_residues,
    inspect_upgrade_system,
};

#[cfg(test)]
fn purge_vault(version_dir: &Path) -> Result<Vec<String>> {
    execute_purge(&preview_purge(version_dir)?)
}

/// 核心互联服务 `micont_service`（XiaoMi Continuity Service / Lyra 引擎）健康状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MicontHealth {
    /// 已安装且正在运行（含启动初始化中的 START_PENDING）
    HealthyRunning {
        start_mode: String,
        depends_mi_service: bool,
        mi_service_usable: bool,
    },
    /// 已安装但未运行（非禁用）
    InstalledStopped {
        start_mode: String,
        depends_mi_service: bool,
        mi_service_usable: bool,
    },
    /// 已安装但被禁用（DISABLED）
    Disabled { depends_mi_service: bool },
    /// 服务缺失（SCM 1060 且注册表键不存在）—— 典型官方安装 60s 超时自删症状
    Missing,
    /// 处于待删状态（1072 或注册表 DeleteFlag != 0）—— 关机/重启后将彻底消失
    MarkedForDelete { running: bool },
    /// 注册表键存在但 SCM 尚未加载（需重启生效）
    PendingReboot { start_mode: String },
    /// 查询失败（如权限不足）
    Unknown(String),
}

impl MicontHealth {
    pub fn is_broken(&self) -> bool {
        matches!(
            self,
            Self::Missing
                | Self::MarkedForDelete { .. }
                | Self::Disabled { .. }
                | Self::InstalledStopped { .. }
                | Self::PendingReboot { .. }
                | Self::HealthyRunning {
                    depends_mi_service: true,
                    mi_service_usable: false,
                    ..
                }
        )
    }

    pub fn is_optimal(&self) -> bool {
        matches!(
            self,
            Self::HealthyRunning {
                start_mode,
                depends_mi_service,
                mi_service_usable,
            } if start_mode == "delayed-auto" && *depends_mi_service == *mi_service_usable
        )
    }

    pub fn summary_text(&self) -> String {
        match self {
            Self::HealthyRunning {
                start_mode,
                depends_mi_service,
                mi_service_usable,
            } => {
                let dep = match (*depends_mi_service, *mi_service_usable) {
                    (true, true) => "已依赖 MiService",
                    (false, true) => "未配置依赖 MiService（可点击优化）",
                    (false, false) => "MiService 已禁用或未安装（未写入失效依赖）",
                    (true, false) => "⚠ 仍依赖已禁用/缺失的 MiService（请点击修复剥离失效依赖）",
                };
                format!("正常 · 运行中（启动类型: {start_mode}，{dep}）")
            }
            Self::InstalledStopped {
                start_mode,
                depends_mi_service,
                mi_service_usable,
            } => {
                let extra = if *depends_mi_service && !*mi_service_usable {
                    "，且依赖已禁用/缺失的 MiService"
                } else {
                    ""
                };
                format!("异常 · 已安装但未运行（启动类型: {start_mode}{extra}，建议一键修复）")
            }
            Self::Disabled { .. } => "异常 · 服务被禁用（DISABLED，建议一键修复）".into(),
            Self::Missing => {
                "异常 · 服务未安装 (1060，官方 60s 安装超时自删已知 Bug，建议一键修复)".into()
            }
            Self::MarkedForDelete { running } => {
                let st = if *running {
                    "当前虽在运行"
                } else {
                    "当前已停止"
                };
                format!(
                    "危险 · 服务被标为待删（DeleteFlag=1，{st}，下次关机重启后将消失，建议立即修复）"
                )
            }
            Self::PendingReboot { start_mode } => {
                format!("待重启 · 注册表键已存在（{start_mode}），需重启电脑使 SCM 加载")
            }
            Self::Unknown(err) => format!("未知 · 无法检测服务状态 ({err})"),
        }
    }
}

/// 检测核心互联服务 `micont_service` 当前健康状态（只读，不修改系统）。
pub fn detect_micont_health() -> MicontHealth {
    detect_micont_health_with_io(&RealSystemExecutor)
}

fn detect_micont_health_with_io(exec: &dyn SystemExecutor) -> MicontHealth {
    let reg_info = match exec.query_service_reg_key(MICONT_SERVICE_NAME) {
        Ok(info) => info,
        Err(e) => return MicontHealth::Unknown(format!("读取互联服务注册表失败: {e:#}")),
    };
    let depends_mi_service = reg_info
        .as_ref()
        .map(|info| {
            info.depends_on
                .iter()
                .any(|d| d.eq_ignore_ascii_case(MICONT_DEPEND_SERVICE))
        })
        .unwrap_or(false);
    let reg_delete_flag = reg_info.is_some_and(|info| info.delete_flag);
    let mi_service_usable = match check_mi_service_dependency(exec) {
        Ok((usable, _)) => usable,
        Err(e) => return MicontHealth::Unknown(format!("{e:#}")),
    };

    match query_service_info(exec, MICONT_SERVICE_NAME) {
        ServiceQuery::Exists {
            start_mode,
            was_running,
        } => {
            if reg_delete_flag {
                return MicontHealth::MarkedForDelete {
                    running: was_running,
                };
            }
            if start_mode == "disabled" {
                MicontHealth::Disabled { depends_mi_service }
            } else if was_running {
                MicontHealth::HealthyRunning {
                    start_mode,
                    depends_mi_service,
                    mi_service_usable,
                }
            } else {
                MicontHealth::InstalledStopped {
                    start_mode,
                    depends_mi_service,
                    mi_service_usable,
                }
            }
        }
        ServiceQuery::RegistryOnly { start_mode } => MicontHealth::PendingReboot { start_mode },
        ServiceQuery::NotFound => MicontHealth::Missing,
        ServiceQuery::PendingDeleteInScm { was_running } => MicontHealth::MarkedForDelete {
            running: was_running,
        },
        ServiceQuery::OrphanPendingDelete => MicontHealth::MarkedForDelete { running: false },
        ServiceQuery::Error(e) => MicontHealth::Unknown(e),
    }
}

/// 返回（可作为依赖、已禁用）。查询不确定或正等待重启时禁止改写现有依赖。
fn check_mi_service_dependency(exec: &dyn SystemExecutor) -> Result<(bool, bool)> {
    match query_service_info(exec, MICONT_DEPEND_SERVICE) {
        ServiceQuery::Exists { start_mode, .. } => {
            let reg = exec
                .query_service_reg_key(MICONT_DEPEND_SERVICE)?
                .context("MiService 已注册但无法确认注册表状态")?;
            if reg.delete_flag || (reg.start_mode == "disabled") != (start_mode == "disabled") {
                bail!("MiService 待删或启动状态不一致，请重启后再试");
            }
            Ok((start_mode != "disabled", start_mode == "disabled"))
        }
        ServiceQuery::NotFound => Ok((false, false)),
        ServiceQuery::RegistryOnly { .. }
        | ServiceQuery::PendingDeleteInScm { .. }
        | ServiceQuery::OrphanPendingDelete => {
            bail!("MiService 当前处于待重启或待删除状态，保留已有依赖，请重启后再试")
        }
        ServiceQuery::Error(e) => bail!("无法确认 MiService 状态，保留已有依赖: {e}"),
    }
}

/// 修复或优化核心互联服务 `micont_service`：
/// - 针对官方安装超时自删导致的 `1060` 缺失或 `DeleteFlag=1` 待删隐患，使用当前版本目录中
///   验证通过的 `MiSmartShare\micont_service.exe` 重新注册并启动服务；
/// - 统一配置为 `delayed-auto` 延迟自动启动 + 仅在 `MiService` 存在且未禁用时依赖 `MiService`
///   （若 `MiService` 已被禁用则剥离不可用的强依赖）+ 5000ms 崩溃自动重启；
/// - 严格遵守安全边界：仅操作 `micont_service`，绝不执行 `sc delete` 或删除受保护服务注册表键。
pub(crate) fn repair_micont_service(version_dir: &Path) -> Result<Vec<String>> {
    repair_micont_service_with_io(version_dir, &RealSystemExecutor)
}

fn repair_micont_service_with_io(
    version_dir: &Path,
    exec: &dyn SystemExecutor,
) -> Result<Vec<String>> {
    let exe_path = backup::safe_join_under(version_dir, r"MiSmartShare\micont_service.exe")?;
    if !exe_path.is_file() {
        bail!(
            "未在当前版本目录找到核心互联程序: {}（请确认小米电脑管家安装完整）",
            exe_path.display()
        );
    }
    backup::ensure_no_reparse_point(&exe_path)?;
    let bin_path_arg = format!("\"{}\"", exe_path.display());

    let (mi_service_usable, mi_service_disabled) = check_mi_service_dependency(exec)?;
    let cur_deps: Vec<String> = exec
        .query_service_reg_key(MICONT_SERVICE_NAME)?
        .map(|info| info.depends_on)
        .unwrap_or_default();
    for dep in &cur_deps {
        validate_service_name_syntax(dep)?;
        if !dep.eq_ignore_ascii_case(MICONT_DEPEND_SERVICE)
            && !matches!(query_service_info(exec, dep),
                ServiceQuery::Exists { start_mode, .. } if start_mode != "disabled")
        {
            bail!("无法确认现有依赖 {dep} 可用，已中止修复并保留现有设置");
        }
    }

    let mut logs = Vec::new();
    let health = detect_micont_health_with_io(exec);
    logs.push(format!(
        "• [互联修复] 修复前检测: {}",
        health.summary_text()
    ));

    let mut need_create = false;
    let mut already_running = false;

    match health {
        MicontHealth::PendingReboot { .. } => {
            bail!(
                "检测到 micont_service 注册表键已存在但 SCM 尚未加载（1060），请先重启电脑后再运行状态检测或修复。"
            );
        }
        MicontHealth::Unknown(e) => {
            bail!("无法查询 micont_service 当前状态（请确认以管理员身份运行）: {e}");
        }
        MicontHealth::Missing => {
            need_create = true;
        }
        MicontHealth::MarkedForDelete { running } => {
            logs.push(
                "• [互联修复] 检测到 micont_service 处于待删锁定（DeleteFlag=1），尝试平稳停止以让 SCM 释放待删标记...".into(),
            );
            if running {
                let _ = exec.run(SystemTool::Sc, &["stop", MICONT_SERVICE_NAME]);
                wait_service_stopped(exec, MICONT_SERVICE_NAME);
            }
            let after_stop = wait_service_deleted(exec, MICONT_SERVICE_NAME, true);
            if !matches!(after_stop, ServiceQuery::NotFound) {
                bail!(
                    "micont_service 仍处于待删锁定状态（{after_stop:?}，可能仍有进程持有 SCM 句柄）。请先完全退出小米电脑管家并重启电脑，再运行本修复。"
                );
            }
            logs.push("✓ [互联修复] 原待删标记已释放，准备全新重建服务".into());
            need_create = true;
        }
        MicontHealth::Disabled { .. } => {
            already_running = false;
        }
        MicontHealth::InstalledStopped { .. } => {
            already_running = false;
        }
        MicontHealth::HealthyRunning { .. } => {
            already_running = true;
        }
    }

    let had_mi_dep = cur_deps
        .iter()
        .any(|d| d.eq_ignore_ascii_case(MICONT_DEPEND_SERVICE));
    let mut stripped_disabled_dep = false;
    let dep_arg: Option<String> = if mi_service_usable {
        let mut merged = Vec::new();
        for d in &cur_deps {
            if !merged.iter().any(|x: &String| x.eq_ignore_ascii_case(d)) {
                merged.push(d.clone());
            }
        }
        if !merged
            .iter()
            .any(|x| x.eq_ignore_ascii_case(MICONT_DEPEND_SERVICE))
        {
            merged.push(MICONT_DEPEND_SERVICE.to_string());
        }
        Some(merged.join("/"))
    } else if had_mi_dep {
        stripped_disabled_dep = true;
        let kept: Vec<&str> = cur_deps
            .iter()
            .filter(|d| !d.eq_ignore_ascii_case(MICONT_DEPEND_SERVICE))
            .map(String::as_str)
            .collect();
        if kept.is_empty() && need_create {
            None
        } else if kept.is_empty() {
            Some("/".to_string())
        } else {
            Some(kept.join("/"))
        }
    } else if need_create && !cur_deps.is_empty() {
        Some(cur_deps.join("/"))
    } else {
        None
    };

    if need_create {
        let mut args = vec![
            "create",
            MICONT_SERVICE_NAME,
            "binPath=",
            &bin_path_arg,
            "DisplayName=",
            MICONT_DISPLAY_NAME,
            "start=",
            "delayed-auto",
        ];
        if let Some(ref d) = dep_arg {
            args.extend_from_slice(&["depend=", d.as_str()]);
        }
        let create_res = exec.run(SystemTool::Sc, &args);
        if !create_res.ok {
            bail!(
                "重建 micont_service 服务失败 (code={:?}): {}",
                create_res.exit_code,
                create_res.combined_text()
            );
        }
        logs.push(format!(
            "✓ [互联修复] 已重建服务 {MICONT_SERVICE_NAME}（delayed-auto{}）",
            if mi_service_usable {
                "，依赖 MiService"
            } else {
                ""
            }
        ));
    } else {
        let mut args = vec![
            "config",
            MICONT_SERVICE_NAME,
            "binPath=",
            &bin_path_arg,
            "DisplayName=",
            MICONT_DISPLAY_NAME,
            "start=",
            "delayed-auto",
        ];
        if let Some(ref d) = dep_arg {
            args.extend_from_slice(&["depend=", d.as_str()]);
        }
        let cfg_res = exec.run(SystemTool::Sc, &args);
        if !cfg_res.ok {
            bail!(
                "配置 micont_service 服务失败 (code={:?}): {}",
                cfg_res.exit_code,
                cfg_res.combined_text()
            );
        }
        let dep_desc = if mi_service_usable {
            "，依赖 MiService"
        } else if stripped_disabled_dep {
            "，已剥离不可用的 MiService 依赖"
        } else {
            ""
        };
        logs.push(format!(
            "✓ [互联修复] 已更新服务配置为延迟自动启动（delayed-auto{dep_desc}）"
        ));
    }

    if mi_service_disabled {
        logs.push(
            "⚠ [互联修复] 检测到 MiService 当前处于 DISABLED 禁用状态，已禁止写入或保留对已禁用服务的强依赖（防止 micont_service 无法启动）。".into(),
        );
    } else if !mi_service_usable {
        logs.push(
            "⚠ [互联修复] 未检测到 MiService 服务，已跳过 depend= MiService 依赖配置；若仍无法互联请先检查小米基础服务安装。".into(),
        );
    }

    let fail_res = exec.run(
        SystemTool::Sc,
        &[
            "failure",
            MICONT_SERVICE_NAME,
            "reset=",
            "86400",
            "actions=",
            "restart/5000/restart/5000/restart/5000",
        ],
    );
    if fail_res.ok {
        logs.push("✓ [互联修复] 已配置服务异常退出 5 秒自动重启恢复策略".into());
    } else {
        logs.push(format!(
            "• [互联修复] 配置崩溃恢复策略返回非零（不影响服务运行）: {}",
            fail_res.combined_text()
        ));
    }

    if !already_running {
        let start_res = exec.run(SystemTool::Sc, &["start", MICONT_SERVICE_NAME]);
        let start_txt = start_res.combined_text();
        if start_res.ok || start_res.exit_code == Some(1056) || start_txt.contains("1056") {
            logs.push("✓ [互联修复] 已向 SCM 提交启动 micont_service 请求".into());
        } else {
            bail!(
                "启动 micont_service 失败 (code={:?}): {start_txt}",
                start_res.exit_code
            );
        }
    } else {
        logs.push("• [互联修复] micont_service 当前已在运行，无需重复启动".into());
    }

    let post_health = detect_micont_health_with_io(exec);
    logs.push(format!(
        "• [互联修复] 修复后检测: {}",
        post_health.summary_text()
    ));
    if matches!(
        post_health,
        MicontHealth::Missing | MicontHealth::MarkedForDelete { .. } | MicontHealth::Unknown(_)
    ) {
        bail!(
            "修复后核验 micont_service 仍处于异常状态: {}",
            post_health.summary_text()
        );
    }

    logs.push(
        "★ 互联核心服务已就绪！提示：micont_service 首次初始化可能需要 10~90 秒进入完全就绪态，随后重启小米电脑管家即可恢复手机互联。".into(),
    );
    Ok(logs)
}

#[cfg(test)]
mod tests {
    include!("services_cases.rs");
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeSet;

    /// 有状态的模拟 Windows 服务/任务/IFEO 环境，用于真实模拟部分失败、强退中断与二次重试。
    #[derive(Default)]
    struct SimEnv {
        /// SCM 已加载服务: service -> (start_mode, is_running, pending_delete)
        services: BTreeMap<String, (String, bool, bool)>,
        /// 仅存在于注册表、尚未重启加载进 SCM 的服务键: service -> (start_mode, delete_flag)
        reg_only_services: BTreeMap<String, (String, bool)>,
        /// 服务注册表额外元数据: DependOnService 列表与显式 DeleteFlag（用于模拟运行中带 DeleteFlag=1）
        reg_depends: BTreeMap<String, Vec<String>>,
        service_images: BTreeMap<String, String>,
        reg_delete_flags: BTreeSet<String>,
        /// 若为 true，模拟真实 Windows 行为：reg import 仅写入 reg_only_services（SCM 仍返回 1060 直到重启）
        reg_import_deferred_until_reboot: bool,
        /// task -> (xml_bytes, is_disabled)
        tasks: BTreeMap<String, (Vec<u8>, bool)>,
        ifeo: BTreeMap<String, String>,
        /// 故障注入配置
        fail_query_svc_denied: BTreeSet<String>,
        fail_query_task_denied: BTreeSet<String>,
        fail_reg_export: BTreeSet<String>,
        corrupt_reg_export: BTreeSet<String>,
        fail_sc_delete: BTreeSet<String>,
        pending_delete_on_sc_delete: BTreeSet<String>,
        /// 模拟 sc delete 后短暂返回 1072 (PendingDelete) N 次，随后彻底消失为 1060
        transient_pending_delete_checks: BTreeMap<String, usize>,
        fail_reg_import: BTreeSet<String>,
        fail_schtasks_create: BTreeSet<String>,
        fail_ifeo: bool,
        calls: Vec<(SystemTool, Vec<String>)>,
    }

    struct SimExecutor {
        env: RefCell<SimEnv>,
    }

    impl SimExecutor {
        fn new(env: SimEnv) -> Self {
            Self {
                env: RefCell::new(env),
            }
        }

        fn calls(&self) -> Vec<(SystemTool, Vec<String>)> {
            self.env.borrow().calls.clone()
        }

        fn clear_calls(&self) {
            self.env.borrow_mut().calls.clear();
        }
    }

    impl SystemExecutor for SimExecutor {
        fn run(&self, tool: SystemTool, args: &[&str]) -> CmdResult {
            let mut env = self.env.borrow_mut();
            env.calls
                .push((tool, args.iter().map(|s| s.to_string()).collect()));

            match (tool, args.first().copied()) {
                (SystemTool::Sc, Some("qc")) => {
                    let svc = args[1];
                    if env.fail_query_svc_denied.contains(svc) {
                        return CmdResult {
                            ok: false,
                            exit_code: Some(5),
                            stdout: Vec::new(),
                            stderr: b"[SC] OpenService FAILED 5: Access is denied.".to_vec(),
                        };
                    }
                    let is_pending = matches!(env.services.get(svc), Some((_, _, true)));
                    if is_pending {
                        if let Some(rem) = env.transient_pending_delete_checks.get_mut(svc) {
                            if *rem > 0 {
                                *rem -= 1;
                                return CmdResult {
                                    ok: false,
                                    exit_code: Some(1072),
                                    stdout: Vec::new(),
                                    stderr: b"[SC] OpenService FAILED 1072: The specified service has been marked for deletion.".to_vec(),
                                };
                            }
                            env.services.remove(svc);
                            return CmdResult {
                                ok: false,
                                exit_code: Some(1060),
                                stdout: Vec::new(),
                                stderr: b"[SC] OpenService FAILED 1060: The specified service does not exist as an installed service.".to_vec(),
                            };
                        }
                        return CmdResult {
                            ok: false,
                            exit_code: Some(1072),
                            stdout: Vec::new(),
                            stderr: b"[SC] OpenService FAILED 1072: The specified service has been marked for deletion.".to_vec(),
                        };
                    }
                    match env.services.get(svc) {
                        Some((_, _, true)) => unreachable!(),
                        Some((mode, _, false)) => {
                            let st = match mode.as_str() {
                                "boot" => "0   BOOT_START",
                                "system" => "1   SYSTEM_START",
                                "auto" => "2   AUTO_START",
                                "delayed-auto" => "2   AUTO_START  (DELAYED)",
                                "disabled" => "4   DISABLED",
                                _ => "3   DEMAND_START",
                            };
                            CmdResult {
                                ok: true,
                                exit_code: Some(0),
                                stdout: format!("        START_TYPE         : {st}\r\n").into_bytes(),
                                stderr: Vec::new(),
                            }
                        }
                        None => CmdResult {
                            ok: false,
                            exit_code: Some(1060),
                            stdout: Vec::new(),
                            stderr: b"[SC] OpenService FAILED 1060: The specified service does not exist as an installed service.".to_vec(),
                        },
                    }
                }
                (SystemTool::Sc, Some("query")) => {
                    let svc = args[1];
                    match env.services.get(svc) {
                        Some((_, running, _)) => {
                            let st = if *running { "4  RUNNING" } else { "1  STOPPED" };
                            CmdResult {
                                ok: true,
                                exit_code: Some(0),
                                stdout: format!("        STATE              : {st}\r\n")
                                    .into_bytes(),
                                stderr: Vec::new(),
                            }
                        }
                        None => CmdResult {
                            ok: false,
                            exit_code: Some(1060),
                            stdout: Vec::new(),
                            stderr: b"FAILED 1060".to_vec(),
                        },
                    }
                }
                (SystemTool::Sc, Some("stop")) => {
                    let svc = args[1];
                    let has_delete_flag = env.reg_delete_flags.contains(svc)
                        || matches!(env.services.get(svc), Some((_, _, true)));
                    if let Some((_, running, _)) = env.services.get_mut(svc) {
                        *running = false;
                        // 模拟 Windows SCM：带 DeleteFlag=1 的运行服务停止后立即被 SCM 卸载清除
                        if has_delete_flag {
                            env.services.remove(svc);
                            env.reg_delete_flags.remove(svc);
                            env.reg_depends.remove(svc);
                        }
                        CmdResult {
                            ok: true,
                            exit_code: Some(0),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        }
                    } else {
                        CmdResult {
                            ok: false,
                            exit_code: Some(1060),
                            stdout: Vec::new(),
                            stderr: b"FAILED 1060".to_vec(),
                        }
                    }
                }
                (SystemTool::Sc, Some("create")) => {
                    let svc = args[1];
                    if env.services.contains_key(svc) || env.reg_only_services.contains_key(svc) {
                        return CmdResult {
                            ok: false,
                            exit_code: Some(1073),
                            stdout: Vec::new(),
                            stderr: b"[SC] CreateService FAILED 1073: The specified service already exists.".to_vec(),
                        };
                    }
                    let mut start_mode = "demand".to_string();
                    let mut depends = Vec::new();
                    let mut idx = 2;
                    while idx + 1 < args.len() {
                        match args[idx] {
                            "binPath=" => {
                                env.service_images
                                    .insert(svc.to_string(), args[idx + 1].to_string());
                            }
                            "start=" => start_mode = args[idx + 1].to_string(),
                            "depend=" => {
                                depends = args[idx + 1]
                                    .split('/')
                                    .filter(|s| !s.is_empty())
                                    .map(|s| s.to_string())
                                    .collect();
                            }
                            _ => {}
                        }
                        idx += 2;
                    }
                    env.services
                        .insert(svc.to_string(), (start_mode, false, false));
                    if !depends.is_empty() {
                        env.reg_depends.insert(svc.to_string(), depends);
                    }
                    CmdResult {
                        ok: true,
                        exit_code: Some(0),
                        stdout: b"[SC] CreateService SUCCESS".to_vec(),
                        stderr: Vec::new(),
                    }
                }
                (SystemTool::Sc, Some("start")) => {
                    let svc = args[1];
                    if let Some((_, running, false)) = env.services.get_mut(svc) {
                        *running = true;
                        CmdResult {
                            ok: true,
                            exit_code: Some(0),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        }
                    } else {
                        CmdResult {
                            ok: false,
                            exit_code: Some(1060),
                            stdout: Vec::new(),
                            stderr: b"FAILED 1060".to_vec(),
                        }
                    }
                }
                (SystemTool::Sc, Some("config")) => {
                    let svc = args[1];
                    let mut new_mode: Option<String> = None;
                    let mut new_depends: Option<Vec<String>> = None;
                    let mut idx = 2;
                    while idx + 1 < args.len() {
                        match args[idx] {
                            "start=" => new_mode = Some(args[idx + 1].to_string()),
                            "depend=" => {
                                new_depends = Some(
                                    args[idx + 1]
                                        .split('/')
                                        .filter(|s| !s.is_empty())
                                        .map(|s| s.to_string())
                                        .collect(),
                                );
                            }
                            _ => {}
                        }
                        idx += 2;
                    }
                    if let Some((mode, _, false)) = env.services.get_mut(svc) {
                        if let Some(m) = new_mode {
                            *mode = m;
                        }
                        if let Some(deps) = new_depends {
                            env.reg_depends.insert(svc.to_string(), deps);
                        }
                        CmdResult {
                            ok: true,
                            exit_code: Some(0),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        }
                    } else {
                        CmdResult {
                            ok: false,
                            exit_code: Some(1060),
                            stdout: Vec::new(),
                            stderr: b"FAILED 1060".to_vec(),
                        }
                    }
                }
                (SystemTool::Sc, Some("failure")) => {
                    let svc = args[1];
                    if env.services.contains_key(svc) {
                        CmdResult {
                            ok: true,
                            exit_code: Some(0),
                            stdout: b"[SC] ChangeServiceConfig2 SUCCESS".to_vec(),
                            stderr: Vec::new(),
                        }
                    } else {
                        CmdResult {
                            ok: false,
                            exit_code: Some(1060),
                            stdout: Vec::new(),
                            stderr: b"FAILED 1060".to_vec(),
                        }
                    }
                }
                (SystemTool::Sc, Some("delete")) => {
                    let svc = args[1];
                    if env.fail_sc_delete.contains(svc) {
                        return CmdResult {
                            ok: false,
                            exit_code: Some(5),
                            stdout: Vec::new(),
                            stderr: b"[SC] DeleteService FAILED 5: Access is denied.".to_vec(),
                        };
                    }
                    if env.pending_delete_on_sc_delete.contains(svc)
                        || env.transient_pending_delete_checks.contains_key(svc)
                    {
                        if let Some(entry) = env.services.get_mut(svc) {
                            entry.2 = true;
                        }
                        return CmdResult {
                            ok: true,
                            exit_code: Some(0),
                            stdout: b"[SC] DeleteService SUCCESS".to_vec(),
                            stderr: Vec::new(),
                        };
                    }
                    env.services.remove(svc);
                    CmdResult {
                        ok: true,
                        exit_code: Some(0),
                        stdout: b"[SC] DeleteService SUCCESS".to_vec(),
                        stderr: Vec::new(),
                    }
                }
                (SystemTool::Reg, Some("export")) => {
                    let key = args[1];
                    let out_path = args[2];
                    let svc = key.rsplit('\\').next().unwrap_or("");
                    if env.fail_reg_export.contains(svc) {
                        return CmdResult {
                            ok: false,
                            exit_code: Some(1),
                            stdout: Vec::new(),
                            stderr: b"ERROR: Access is denied.".to_vec(),
                        };
                    }
                    if env.corrupt_reg_export.contains(svc) {
                        fs::write(out_path, b"corrupt garbage").unwrap();
                    } else {
                        let mode = env
                            .services
                            .get(svc)
                            .map(|v| v.0.as_str())
                            .or_else(|| env.reg_only_services.get(svc).map(|v| v.0.as_str()))
                            .unwrap();
                        let has_del_flag = env.reg_delete_flags.contains(svc)
                            || matches!(env.services.get(svc), Some((_, _, true)))
                            || matches!(env.reg_only_services.get(svc), Some((_, true)));
                        fs::write(
                            out_path,
                            make_reg_with_mode_and_delete_flag(svc, mode, has_del_flag),
                        )
                        .unwrap();
                    }
                    CmdResult {
                        ok: true,
                        exit_code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }
                }
                (SystemTool::Reg, Some("import")) => {
                    let path = args[1];
                    let stem = Path::new(path)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    if env.fail_reg_import.contains(stem) {
                        return CmdResult {
                            ok: false,
                            exit_code: Some(1),
                            stdout: Vec::new(),
                            stderr: b"ERROR: Error accessing the registry.".to_vec(),
                        };
                    }
                    let parsed = parse_reg_backup(Path::new(path), stem).unwrap();
                    if parsed.delete_flag {
                        env.reg_delete_flags.insert(stem.to_string());
                    }
                    if env.reg_import_deferred_until_reboot {
                        env.reg_only_services.insert(
                            stem.to_string(),
                            (parsed.start_mode.into(), parsed.delete_flag),
                        );
                    } else {
                        env.services.insert(
                            stem.to_string(),
                            (parsed.start_mode.into(), false, parsed.delete_flag),
                        );
                    }
                    CmdResult {
                        ok: true,
                        exit_code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }
                }
                (SystemTool::Schtasks, Some("/Query")) => {
                    let tn = args[2];
                    if env.fail_query_task_denied.contains(tn) {
                        return CmdResult {
                            ok: false,
                            exit_code: Some(1),
                            stdout: Vec::new(),
                            stderr: b"ERROR: Access is denied.".to_vec(),
                        };
                    }
                    match env.tasks.get(tn) {
                        Some((xml, _)) => CmdResult {
                            ok: true,
                            exit_code: Some(0),
                            stdout: xml.clone(),
                            stderr: Vec::new(),
                        },
                        None => CmdResult {
                            ok: false,
                            exit_code: Some(1),
                            stdout: Vec::new(),
                            stderr: b"ERROR: The system cannot find the file specified.".to_vec(),
                        },
                    }
                }
                (SystemTool::Schtasks, Some("/Delete")) => {
                    let tn = args[2];
                    env.tasks.remove(tn);
                    CmdResult {
                        ok: true,
                        exit_code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }
                }
                (SystemTool::Schtasks, Some("/Create")) => {
                    let tn = args[2];
                    let xml_path = args[4];
                    if env.fail_schtasks_create.contains(tn) {
                        return CmdResult {
                            ok: false,
                            exit_code: Some(1),
                            stdout: Vec::new(),
                            stderr: b"ERROR: Access is denied.".to_vec(),
                        };
                    }
                    let xml_bytes = fs::read(xml_path).unwrap();
                    env.tasks.insert(tn.to_string(), (xml_bytes, false));
                    CmdResult {
                        ok: true,
                        exit_code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }
                }
                (SystemTool::Schtasks, Some("/Change")) => {
                    let tn = args[2];
                    let enable = args.contains(&"/ENABLE");
                    if let Some((xml, dis)) = env.tasks.get_mut(tn) {
                        *dis = !enable;
                        if let Ok(mut text) = String::from_utf8(xml.clone()) {
                            let (from, to) = if enable {
                                ("<Enabled>false</Enabled>", "<Enabled>true</Enabled>")
                            } else {
                                ("<Enabled>true</Enabled>", "<Enabled>false</Enabled>")
                            };
                            if let Some(settings_idx) = text.find("<Settings") {
                                let head = text[..settings_idx].to_string();
                                let tail = text[settings_idx..].to_string();
                                let new_tail = if tail.contains(from) {
                                    tail.replacen(from, to, 1)
                                } else if !enable
                                    && tail.contains("<Settings>")
                                    && !tail.contains("<Enabled>")
                                {
                                    tail.replacen(
                                        "<Settings>",
                                        "<Settings><Enabled>false</Enabled>",
                                        1,
                                    )
                                } else {
                                    tail
                                };
                                text = format!("{head}{new_tail}");
                            }
                            *xml = text.into_bytes();
                        }
                        CmdResult {
                            ok: true,
                            exit_code: Some(0),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        }
                    } else {
                        CmdResult {
                            ok: false,
                            exit_code: Some(1),
                            stdout: Vec::new(),
                            stderr: b"ERROR: The system cannot find the file specified.".to_vec(),
                        }
                    }
                }
                _ => CmdResult {
                    ok: true,
                    exit_code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                },
            }
        }

        fn query_ifeo_debugger(&self, exe: &str) -> Result<Option<String>> {
            if self.env.borrow().fail_ifeo {
                bail!("mock IFEO query denied");
            }
            Ok(self.env.borrow().ifeo.get(exe).cloned())
        }

        fn set_ifeo_debugger(&self, exe: &str, debugger: Option<&str>) -> Result<bool> {
            if self.env.borrow().fail_ifeo {
                bail!("mock IFEO write denied");
            }
            let mut env = self.env.borrow_mut();
            if let Some(val) = debugger {
                env.ifeo.insert(exe.to_string(), val.to_string());
                Ok(true)
            } else {
                Ok(env.ifeo.remove(exe).is_some())
            }
        }

        fn query_service_image(&self, svc: &str) -> Result<Option<String>> {
            Ok(self.env.borrow().service_images.get(svc).cloned())
        }

        fn query_service_reg_key(&self, svc: &str) -> Result<Option<ServiceRegInfo>> {
            validate_service_name_syntax(svc)?;
            let env = self.env.borrow();
            let depends_on = env.reg_depends.get(svc).cloned().unwrap_or_default();
            if let Some((mode, _, pending)) = env.services.get(svc) {
                return Ok(Some(ServiceRegInfo {
                    start_mode: mode.clone(),
                    delete_flag: *pending || env.reg_delete_flags.contains(svc),
                    depends_on,
                }));
            }
            if let Some((mode, del_flag)) = env.reg_only_services.get(svc) {
                return Ok(Some(ServiceRegInfo {
                    start_mode: mode.clone(),
                    delete_flag: *del_flag || env.reg_delete_flags.contains(svc),
                    depends_on,
                }));
            }
            Ok(None)
        }

        fn set_service_reg_start_mode(&self, svc: &str, mode: &str) -> Result<()> {
            validate_safe_service_name(svc)?;
            validate_safe_start_mode(mode)?;
            let mut env = self.env.borrow_mut();
            if let Some((m, _)) = env.reg_only_services.get_mut(svc) {
                *m = mode.to_string();
                return Ok(());
            }
            if let Some((m, _, _)) = env.services.get_mut(svc) {
                *m = mode.to_string();
                return Ok(());
            }
            bail!("mock reg service key not found: {svc}")
        }

        fn delete_service_reg_key(&self, svc: &str) -> Result<()> {
            validate_safe_service_name(svc)?;
            let mut env = self.env.borrow_mut();
            env.reg_only_services.remove(svc);
            env.reg_delete_flags.remove(svc);
            Ok(())
        }

        fn sleep_ms(&self, _ms: u64) {}
    }

    /// 在第 N 次状态写盘时注入错误（模拟写前日志失败或命令执行后提交落盘前进程强退）。
    struct FaultStateStore {
        fail_on_call: usize,
        count: Cell<usize>,
    }

    impl FaultStateStore {
        fn fail_on(call_index_1based: usize) -> Self {
            Self {
                fail_on_call: call_index_1based,
                count: Cell::new(0),
            }
        }
    }

    impl StateStore for FaultStateStore {
        fn save(&self, version_dir: &Path, state: &ServicePruneState) -> Result<()> {
            let cur = self.count.get() + 1;
            self.count.set(cur);
            if cur == self.fail_on_call {
                bail!("SIMULATED_CRASH_ON_SAVE_{cur}");
            }
            save_state_to_disk(version_dir, state)
        }
    }

    fn make_temp_version_dir(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "bettermipc_svc_test_{}_{}",
            tag,
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let ver = root.join("6.0.0.39");
        fs::create_dir_all(ver.join("Plugins/netfilter2")).unwrap();
        fs::create_dir_all(ver.join("MiSmartShare")).unwrap();
        ver
    }

    fn make_valid_reg_utf16le(svc: &str) -> Vec<u8> {
        make_reg_with_mode(svc, "demand")
    }

    fn make_reg_with_mode(svc: &str, mode: &str) -> Vec<u8> {
        make_reg_with_mode_and_delete_flag(svc, mode, false)
    }

    fn make_reg_with_mode_and_delete_flag(svc: &str, mode: &str, delete_flag: bool) -> Vec<u8> {
        let start = match mode {
            "boot" => 0,
            "system" => 1,
            "auto" | "delayed-auto" => 2,
            "demand" => 3,
            "disabled" => 4,
            _ => panic!("未知服务启动类型 {mode}"),
        };
        let delayed = u32::from(mode == "delayed-auto");
        let del_line = if delete_flag {
            "\"DeleteFlag\"=dword:00000001\r\n"
        } else {
            ""
        };
        let content = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\{svc}]\r\n\"Start\"=dword:{start:08x}\r\n\"DelayedAutostart\"=dword:{delayed:08x}\r\n{del_line}\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\{svc}\\Parameters]\r\n\"Flag\"=dword:00000001\r\n"
        );
        let mut out = vec![0xFF, 0xFE];
        for u in content.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn sample_mismatched_schtasks_xml() -> Vec<u8> {
        b"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\r\n<Task version=\"1.4\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\r\n  <RegistrationInfo>\r\r\n    <URI>\\XiaomiPCHostTask</URI>\r\r\n  </RegistrationInfo>\r\r\n  <Actions Context=\"Author\">\r\r\n    <Exec>\r\r\n      <Command>\"C:\\Program Files\\MI\\XiaomiPCManager\\6.0.0.39\\XiaomiPcHost.exe\"</Command>\r\r\n    </Exec>\r\r\n  </Actions>\r\r\n</Task>"
            .to_vec()
    }

    #[test]
    fn test_task_xml_rejects_mismatched_encoding_xxe_and_uri_mismatch() {
        let raw = sample_mismatched_schtasks_xml();
        assert!(validate_task_xml_bytes(&raw, Some("\\XiaomiPCHostTask")).is_err());

        let norm = normalize_task_xml_to_utf16le(&raw).unwrap();
        assert_eq!(&norm[..2], &[0xFF, 0xFE]);
        validate_task_xml_bytes(&norm, Some("\\XiaomiPCHostTask")).unwrap();
        // URI 不匹配必须拦截
        assert!(validate_task_xml_bytes(&norm, Some("\\OtherTask")).is_err());

        let decoded = decode_utf16_bom(&norm).unwrap().unwrap();
        assert!(decoded.starts_with("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task"));
        assert!(!decoded.contains("\r\r\n"));
        assert!(!decoded.contains("\r\n\r\n"));

        // XXE / DOCTYPE 必须拦截
        let xxe = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///c:/windows/win.ini\">]>\n<Task></Task>";
        assert!(validate_task_xml_bytes(xxe, None).is_err());
    }

    #[test]
    fn test_reg_validation_rejects_foreign_keys_and_delete_keys() {
        let ver = make_temp_version_dir("reg_sec");
        let reg_path = ver.join("evil.reg");

        // 含越权 Run 键必须拦截
        let evil = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\netfilter2]\r\n\"Start\"=dword:3\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\"Backdoor\"=\"calc.exe\"\r\n";
        fs::write(&reg_path, evil.as_bytes()).unwrap();
        assert!(
            format!(
                "{:#}",
                validate_reg_backup_file(&reg_path, "netfilter2").unwrap_err()
            )
            .contains("越权注册表键")
        );

        // 含删除键语法 `[-HKEY_...]` 必须拦截
        let del_key = "Windows Registry Editor Version 5.00\r\n\r\n[-HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\netfilter2]\r\n";
        fs::write(&reg_path, del_key.as_bytes()).unwrap();
        assert!(
            format!(
                "{:#}",
                validate_reg_backup_file(&reg_path, "netfilter2").unwrap_err()
            )
            .contains("删除键指令")
        );

        // 合法含子键的 .reg 通过校验
        fs::write(&reg_path, make_valid_reg_utf16le("netfilter2")).unwrap();
        validate_reg_backup_file(&reg_path, "netfilter2").unwrap();

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_group_second_item_backup_fail_or_query_denied_leaves_entire_group_untouched() {
        // 断点 1A：audio_cast 组有 MiPlayCastService + MAFSvr，后一项 MAFSvr 导出备份失败
        // 必须验证：整组没有停任何服务、没有删任何服务、同组文件原封不动！
        let ver = make_temp_version_dir("group_second_backup_fail");
        fs::write(ver.join(r"MiSmartShare\MiPCAudio.exe"), b"bin").unwrap();
        fs::write(ver.join(r"MiSmartShare\MiPlayCastService.exe"), b"bin").unwrap();
        fs::write(ver.join(r"MiSmartShare\MAFSvr.exe"), b"bin").unwrap();

        let mut env = SimEnv::default();
        env.services
            .insert("MiPlayCastService".into(), ("auto".into(), true, false));
        env.services
            .insert("MAFSvr".into(), ("auto".into(), true, false));
        env.fail_reg_export.insert("MAFSvr".into());
        let exec = SimExecutor::new(env);

        let mut cfg = ServiceConfig::all_keep();
        cfg.audio_cast = ServiceMode::RemoveB2;

        assert!(apply_with_io(&ver, &[], &cfg, false, &exec, &DiskStateStore).is_err());

        // 严禁调用任何 sc stop 或 sc delete！
        let called_stop_or_del = exec.calls().iter().any(|(t, a)| {
            *t == SystemTool::Sc && matches!(a.first().map(|s| s.as_str()), Some("stop" | "delete"))
        });
        assert!(
            !called_stop_or_del,
            "同组后项备份失败时绝不可停服务或删服务"
        );
        assert!(
            exec.env.borrow().services["MiPlayCastService"].1,
            "第一项服务仍应保持运行态"
        );
        assert!(
            ver.join(r"MiSmartShare\MiPCAudio.exe").is_file(),
            "同组文件必须留在原位"
        );
        assert!(
            ver.join(r"MiSmartShare\MAFSvr.exe").is_file(),
            "同组文件必须留在原位"
        );

        // 断点 1B：查询权限不足（Access Denied）不得当作对象不存在，必须整组中止且不移文件
        let mut env2 = SimEnv::default();
        env2.fail_query_svc_denied.insert("netfilter2".into());
        fs::write(ver.join(r"Plugins\PluginNetProtect.dll"), b"dll").unwrap();
        let exec2 = SimExecutor::new(env2);
        let mut cfg2 = ServiceConfig::all_keep();
        cfg2.net_protect = ServiceMode::RemoveB2;

        assert!(apply_with_io(&ver, &[], &cfg2, false, &exec2, &DiskStateStore).is_err());
        assert!(
            ver.join(r"Plugins\PluginNetProtect.dll").is_file(),
            "查询权限不足时不得把服务当成不存在进而移走同组文件"
        );

        // 断点 1C：计划任务查询权限不足（Access Denied）同样不得当作不存在进而移走同组插件
        let mut env3 = SimEnv::default();
        env3.fail_query_task_denied
            .insert("\\XiaomiPCHostTask".into());
        fs::write(ver.join(r"Plugins\PluginAppRepair.dll"), b"dll").unwrap();
        let exec3 = SimExecutor::new(env3);
        let mut cfg3 = ServiceConfig::all_keep();
        cfg3.aux_plugins_task = ServiceMode::RemoveB2;

        assert!(apply_with_io(&ver, &[], &cfg3, false, &exec3, &DiskStateStore).is_err());
        assert!(
            ver.join(r"Plugins\PluginAppRepair.dll").is_file(),
            "任务查询权限不足时不得把任务当成不存在进而移走同组插件"
        );

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_resolve_trusted_system_tools_point_to_system32() {
        #[cfg(windows)]
        for tool in [SystemTool::Sc, SystemTool::Reg, SystemTool::Schtasks] {
            let p = resolve_trusted_system_tool(tool).unwrap();
            assert!(p.is_absolute(), "必须返回绝对路径: {}", p.display());
            assert!(p.is_file(), "系统工具必须存在: {}", p.display());
            let lower = p.to_string_lossy().to_ascii_lowercase();
            assert!(
                lower.contains("\\system32\\") && lower.ends_with(tool.exe_name()),
                "应指向 System32 可信路径: {}",
                p.display()
            );
        }
    }

    #[test]
    fn test_revert_blocks_tampered_state_traversal_and_foreign_reg() {
        let ver = make_temp_version_dir("tampered_revert");
        let vault = backup::vault_root_for(&ver);
        fs::create_dir_all(vault.join("services")).unwrap();
        fs::create_dir_all(vault.join("files")).unwrap();

        // 伪造含越权 Run 键的 .reg 备份与目录穿越路径
        let evil_reg = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\netfilter2]\r\n\"Start\"=dword:3\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\"Bad\"=\"calc.exe\"\r\n";
        fs::write(vault.join("services").join("netfilter2.reg"), evil_reg).unwrap();

        let tampered = ServicePruneState {
            source_version: Some("6.0.0.39".into()),
            deleted_services: vec!["netfilter2".into()],
            vaulted_version_paths: vec![r"..\escaped.txt".into()],
            ..Default::default()
        };
        save_state_to_disk(&ver, &tampered).unwrap();

        let exec = SimExecutor::new(SimEnv::default());
        let out = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert_eq!(out.failures.len(), 2);
        // 严禁调用 reg import 导入越权 .reg！
        assert!(
            !exec
                .calls()
                .iter()
                .any(|(t, a)| *t == SystemTool::Reg && a[0] == "import")
        );
        assert!(!ver.parent().unwrap().join("escaped.txt").exists());
        // 失败记录仍保留在状态文件中
        assert!(state_file_path(&vault).is_file());

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_first_delete_succeeds_second_fails_or_pending_keeps_files_and_full_rollback() {
        // 断点 2A：audio_cast 组第一项 MiPlayCastService 删成功，第二项 MAFSvr 删除失败
        let ver = make_temp_version_dir("partial_del_fail");
        fs::write(ver.join(r"MiSmartShare\MiPCAudio.exe"), b"bin").unwrap();
        fs::write(ver.join(r"MiSmartShare\MAFSvr.exe"), b"bin").unwrap();

        let mut env = SimEnv::default();
        env.services
            .insert("MiPlayCastService".into(), ("auto".into(), true, false));
        env.services
            .insert("MAFSvr".into(), ("auto".into(), true, false));
        env.fail_sc_delete.insert("MAFSvr".into());
        let exec = SimExecutor::new(env);

        let mut cfg = ServiceConfig::all_keep();
        cfg.audio_cast = ServiceMode::RemoveB2;

        assert!(apply_with_io(&ver, &[], &cfg, false, &exec, &DiskStateStore).is_err());

        // 同组文件必须留在原位！
        assert!(ver.join(r"MiSmartShare\MiPCAudio.exe").is_file());
        assert!(ver.join(r"MiSmartShare\MAFSvr.exe").is_file());

        // 从磁盘重新加载状态：已删的第一项与被停的第二项必须都有完整回滚记录！
        let state_disk = load_state(&ver);
        assert_eq!(state_disk.deleted_services, vec!["MiPlayCastService"]);
        assert!(
            state_disk
                .stopped_services
                .contains(&"MiPlayCastService".to_string())
        );
        assert!(state_disk.stopped_services.contains(&"MAFSvr".to_string()));
        assert!(state_disk.vaulted_version_paths.is_empty());

        // 执行回滚：MAFSvr 被重新拉起恢复运行，MiPlayCastService 从 .reg 重建，状态文件清空
        let rev = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(rev.failures.is_empty());
        assert!(rev.remaining.is_empty());
        assert!(exec.env.borrow().services.contains_key("MiPlayCastService"));
        assert!(
            exec.env.borrow().services["MAFSvr"].1,
            "MAFSvr 应恢复运行态"
        );

        // 断点 2B：服务删除后处于标记待删（PendingDelete），同样必须跳过同组文件移出且保留回滚记录
        let mut env_pd = SimEnv::default();
        env_pd
            .services
            .insert("netfilter2".into(), ("demand".into(), false, false));
        env_pd
            .pending_delete_on_sc_delete
            .insert("netfilter2".into());
        fs::write(ver.join(r"Plugins\PluginNetProtect.dll"), b"dll").unwrap();
        let exec_pd = SimExecutor::new(env_pd);
        let mut cfg_pd = ServiceConfig::all_keep();
        cfg_pd.net_protect = ServiceMode::RemoveB2;

        assert!(apply_with_io(&ver, &[], &cfg_pd, false, &exec_pd, &DiskStateStore).is_err());
        assert!(
            ver.join(r"Plugins\PluginNetProtect.dll").is_file(),
            "服务处于待删状态时不得移走同组文件"
        );
        assert_eq!(load_state(&ver).deleted_services, vec!["netfilter2"]);

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_wal_write_failure_blocks_system_mutation() {
        // 断点 3A：写前日志落盘失败时，必须阻止后续系统命令执行
        let ver = make_temp_version_dir("wal_fail_blocks");
        let mut env = SimEnv::default();
        env.services
            .insert("netfilter2".into(), ("demand".into(), false, false));
        let exec = SimExecutor::new(env);
        let failing_store = FaultStateStore::fail_on(1);

        let mut cfg = ServiceConfig::all_keep();
        cfg.net_protect = ServiceMode::RemoveB2;

        let err = apply_with_io(&ver, &[], &cfg, false, &exec, &failing_store).unwrap_err();
        assert!(format!("{err:#}").contains("写前日志失败"));

        let called_del = exec
            .calls()
            .iter()
            .any(|(t, a)| *t == SystemTool::Sc && a.first().map(|s| s.as_str()) == Some("delete"));
        assert!(!called_del, "写前日志失败后绝不可执行 sc delete");
        assert!(exec.env.borrow().services.contains_key("netfilter2"));

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_crash_after_apply_mutation_before_commit_recovers_from_disk_and_retries_cleanly() {
        // 断点 3B（Apply 侧强退）：
        // 写前日志 #1 成功落盘 -> sc delete netfilter2 已实际生效 -> 提交保存 #2 模拟强退！
        let ver = make_temp_version_dir("crash_apply_commit");
        let mut env = SimEnv::default();
        env.services
            .insert("netfilter2".into(), ("demand".into(), false, false));
        let exec = SimExecutor::new(env);
        let crash_on_commit = FaultStateStore::fail_on(2);

        let mut cfg = ServiceConfig::all_keep();
        cfg.net_protect = ServiceMode::RemoveB2;

        let err = apply_with_io(&ver, &[], &cfg, false, &exec, &crash_on_commit).unwrap_err();
        assert!(format!("{err:#}").contains("SIMULATED_CRASH_ON_SAVE_2"));

        // 此时系统里 netfilter2 已被删除，而磁盘上只留着未提交的 PendingOp::DeleteService！
        assert!(!exec.env.borrow().services.contains_key("netfilter2"));
        let disk_after_crash = load_state(&ver);
        assert!(disk_after_crash.deleted_services.is_empty());
        assert_eq!(disk_after_crash.pending_ops.len(), 1);

        // 重启后从磁盘重新加载并执行第 1 次还原：对账发现 netfilter2 已删 -> 补录并导入 .reg 恢复！
        exec.clear_calls();
        let rev1 = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(rev1.failures.is_empty());
        assert!(rev1.remaining.is_empty());
        assert!(exec.env.borrow().services.contains_key("netfilter2"));
        assert_eq!(
            exec.calls()
                .iter()
                .filter(|(t, a)| *t == SystemTool::Reg && a[0] == "import")
                .count(),
            1
        );

        // 第 2 次重试：状态已彻底清空，绝不重复执行任何系统命令
        exec.clear_calls();
        let rev2 = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(rev2.failures.is_empty());
        assert!(exec.calls().is_empty());

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_crash_after_revert_mutation_before_commit_does_not_repeat_completed_item_on_retry() {
        // 断点 3C（Revert 侧强退）：
        // 初始状态有 2 项待还原：deleted_services=[netfilter2] 与 deleted_tasks=[\XiaomiPCHostTask]
        // 第 1 次还原：netfilter2 写前日志(#1)成功 -> reg import 已成功生效 -> 提交保存(#2)强退！
        let ver = make_temp_version_dir("crash_revert_commit");
        let vault = backup::vault_root_for(&ver);
        fs::create_dir_all(vault.join("services")).unwrap();
        fs::create_dir_all(vault.join("tasks")).unwrap();
        fs::write(
            vault.join("services").join("netfilter2.reg"),
            make_valid_reg_utf16le("netfilter2"),
        )
        .unwrap();
        // 同时植入旧版畸形 XML，顺带验证重启后仍能修复并重建
        fs::write(
            vault.join("tasks").join("XiaomiPCHostTask.xml"),
            sample_mismatched_schtasks_xml(),
        )
        .unwrap();

        let mut init = ServicePruneState::default();
        init.deleted_services.push("netfilter2".into());
        init.deleted_tasks.push("\\XiaomiPCHostTask".into());
        save_state_to_disk(&ver, &init).unwrap();

        let exec = SimExecutor::new(SimEnv::default());
        let crash_after_reg_import = FaultStateStore::fail_on(2);

        let err = revert_with_io(&ver, false, &exec, &crash_after_reg_import).unwrap_err();
        assert!(format!("{err:#}").contains("SIMULATED_CRASH_ON_SAVE_2"));

        // 确认：netfilter2 实际已导入，磁盘仍存有 RevertServiceImport pending_op 与未执行的 deleted_tasks
        assert!(exec.env.borrow().services.contains_key("netfilter2"));
        assert!(!exec.env.borrow().tasks.contains_key("\\XiaomiPCHostTask"));
        let disk_state = load_state(&ver);
        assert_eq!(disk_state.pending_ops.len(), 1);
        assert_eq!(disk_state.deleted_tasks, vec!["\\XiaomiPCHostTask"]);

        // 重启后重试第 1 次：对账发现 netfilter2 已恢复 -> 绝不重复 reg import，仅重建 \XiaomiPCHostTask！
        exec.clear_calls();
        let r1 = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(r1.failures.is_empty());
        assert!(r1.remaining.is_empty());
        assert_eq!(
            exec.calls()
                .iter()
                .filter(|(t, a)| *t == SystemTool::Reg && a[0] == "import")
                .count(),
            0,
            "已完成的 reg import 不得在重试中重复执行"
        );
        assert_eq!(
            exec.calls()
                .iter()
                .filter(|(t, a)| *t == SystemTool::Schtasks && a[0] == "/Create")
                .count(),
            1,
            "未完成的计划任务重建必须被补齐"
        );
        assert!(exec.env.borrow().tasks.contains_key("\\XiaomiPCHostTask"));
        assert!(!state_file_path(&vault).exists());

        // 重试第 2 次：完全幂等零操作
        exec.clear_calls();
        let r2 = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(r2.failures.is_empty());
        assert!(exec.calls().is_empty());

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_revert_files_only_preserves_system_level_state() {
        let ver = make_temp_version_dir("revert_files_only");
        let vault = backup::vault_root_for(&ver);
        fs::create_dir_all(vault.join("files")).unwrap();
        fs::write(vault.join("files").join("XaAppStore.exe"), b"dummy").unwrap();

        let state = ServicePruneState {
            source_version: Some("6.0.0.39".into()),
            vaulted_version_paths: vec!["XaAppStore.exe".into()],
            deleted_services: vec!["netfilter2".into()],
            deleted_tasks: vec!["\\XiaomiPCHostTask".into()],
            ..Default::default()
        };
        save_state_to_disk(&ver, &state).unwrap();

        let exec = SimExecutor::new(SimEnv::default());
        let out = revert_with_io(&ver, true, &exec, &DiskStateStore).unwrap();
        assert!(out.failures.is_empty());
        assert!(ver.join("XaAppStore.exe").is_file());

        let kept = load_state(&ver);
        assert!(kept.vaulted_version_paths.is_empty());
        assert_eq!(kept.deleted_services, vec!["netfilter2"]);
        assert_eq!(kept.deleted_tasks, vec!["\\XiaomiPCHostTask"]);

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_parse_start_mode_from_qc_all_types_including_kernel_drivers() {
        let real_zh_netfilter2 = "[SC] QueryServiceConfig 成功\r\n\r\nSERVICE_NAME: netfilter2\r\n        TYPE               : 1  KERNEL_DRIVER\r\n        START_TYPE         : 1   SYSTEM_START\r\n        ERROR_CONTROL      : 1   NORMAL\r\n        BINARY_PATH_NAME   : system32\\drivers\\netfilter2.sys\r\n        LOAD_ORDER_GROUP   : PNP_TDI\r\n        TAG                : 9\r\n        DISPLAY_NAME       : netfilter2\r\n        DEPENDENCIES       :\r\n        SERVICE_START_NAME :\r\n";
        assert_eq!(
            parse_start_mode_from_qc(real_zh_netfilter2).as_deref(),
            Some("system")
        );
        assert_eq!(
            parse_start_mode_from_qc("        START_TYPE         : 0   BOOT_START\r\n").as_deref(),
            Some("boot")
        );
        assert_eq!(
            parse_start_mode_from_qc("        START_TYPE         : 2   AUTO_START\r\n").as_deref(),
            Some("auto")
        );
        assert_eq!(
            parse_start_mode_from_qc("        START_TYPE         : 2   AUTO_START  (DELAYED)\r\n")
                .as_deref(),
            Some("delayed-auto")
        );
        assert_eq!(
            parse_start_mode_from_qc("        START_TYPE         : 3   DEMAND_START\r\n")
                .as_deref(),
            Some("demand")
        );
        assert_eq!(
            parse_start_mode_from_qc("        START_TYPE         : 4   DISABLED\r\n").as_deref(),
            Some("disabled")
        );
        assert_eq!(parse_start_mode_from_qc("SERVICE_NAME: foo\r\n"), None);

        for valid in [
            "boot",
            "system",
            "auto",
            "delayed-auto",
            "demand",
            "disabled",
        ] {
            validate_safe_start_mode(valid).unwrap();
        }
        assert!(validate_safe_start_mode("unknown").is_err());
        assert!(validate_safe_start_mode("system && calc").is_err());
    }

    #[test]
    fn test_kernel_driver_system_and_boot_start_b1_b2_apply_and_full_revert() {
        for orig_mode in ["system", "boot"] {
            let ver = make_temp_version_dir(&format!("driver_{orig_mode}"));
            fs::write(ver.join(r"Plugins\PluginNetProtect.dll"), b"dll").unwrap();
            fs::write(ver.join(r"Plugins\netfilter2\netfilter2.sys"), b"sys").unwrap();

            let mut env = SimEnv::default();
            env.services
                .insert("netfilter2".into(), (orig_mode.into(), true, false));
            let exec = SimExecutor::new(env);

            // 1. B1 逻辑禁用 + 完整还原（还原必须恢复原 system/boot 启动类型且不被白名单拦截）
            let mut cfg_b1 = ServiceConfig::all_keep();
            cfg_b1.net_protect = ServiceMode::DisableB1;
            apply_with_io(&ver, &[], &cfg_b1, false, &exec, &DiskStateStore).unwrap();

            assert_eq!(exec.env.borrow().services["netfilter2"].0, "disabled");
            assert!(!exec.env.borrow().services["netfilter2"].1);
            assert!(ver.join(r"Plugins\PluginNetProtect.dll.disabled").is_file());
            assert_eq!(
                load_state(&ver)
                    .disabled_services
                    .get("netfilter2")
                    .map(String::as_str),
                Some(orig_mode)
            );

            let rev_b1 = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
            assert!(
                rev_b1.failures.is_empty(),
                "B1 还原不应失败: {:?}",
                rev_b1.failures
            );
            assert!(rev_b1.remaining.is_empty());
            assert_eq!(exec.env.borrow().services["netfilter2"].0, orig_mode);
            assert!(exec.env.borrow().services["netfilter2"].1);
            assert!(ver.join(r"Plugins\PluginNetProtect.dll").is_file());

            // 2. B2 永久移除 + 完整还原
            let mut cfg_b2 = ServiceConfig::all_keep();
            cfg_b2.net_protect = ServiceMode::RemoveB2;
            apply_with_io(&ver, &[], &cfg_b2, false, &exec, &DiskStateStore).unwrap();

            assert!(!exec.env.borrow().services.contains_key("netfilter2"));
            assert!(!ver.join(r"Plugins\PluginNetProtect.dll").exists());
            assert!(!ver.join(r"Plugins\netfilter2").exists());

            let rev_b2 = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
            assert!(
                rev_b2.failures.is_empty(),
                "B2 还原不应失败: {:?}",
                rev_b2.failures
            );
            assert!(rev_b2.remaining.is_empty());
            assert!(exec.env.borrow().services.contains_key("netfilter2"));
            assert!(ver.join(r"Plugins\PluginNetProtect.dll").is_file());
            assert!(ver.join(r"Plugins\netfilter2\netfilter2.sys").is_file());

            let _ = fs::remove_dir_all(ver.parent().unwrap());
        }
    }

    #[test]
    fn test_b2_waits_for_transient_pending_delete_to_settle() {
        let ver = make_temp_version_dir("transient_pending_delete");
        fs::write(ver.join(r"Plugins\PluginNetProtect.dll"), b"dll").unwrap();
        fs::write(ver.join(r"Plugins\netfilter2\netfilter2.sys"), b"sys").unwrap();

        let mut env = SimEnv::default();
        env.services
            .insert("netfilter2".into(), ("system".into(), true, false));
        // 模拟内核驱动 sc delete 后前 3 次查询仍在卸载中 (1072)，第 4 次卸载完成 (1060)
        env.transient_pending_delete_checks
            .insert("netfilter2".into(), 3);
        let exec = SimExecutor::new(env);

        let mut cfg = ServiceConfig::all_keep();
        cfg.net_protect = ServiceMode::RemoveB2;
        apply_with_io(&ver, &[], &cfg, false, &exec, &DiskStateStore).unwrap();

        assert!(!exec.env.borrow().services.contains_key("netfilter2"));
        assert!(!ver.join(r"Plugins\PluginNetProtect.dll").exists());
        assert!(!ver.join(r"Plugins\netfilter2").exists());

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_b2_reapply_without_reboot_cleans_reg_import_and_prevents_resurrection() {
        let ver = make_temp_version_dir("b2_reapply_no_reboot");
        fs::write(ver.join(r"Plugins\PluginNetProtect.dll"), b"dll").unwrap();
        fs::write(ver.join(r"Plugins\netfilter2\netfilter2.sys"), b"sys").unwrap();
        fs::write(ver.join(r"MiSmartShare\MAFSvr.exe"), b"bin").unwrap();
        fs::write(ver.join(r"MiSmartShare\MiPlayCastService.exe"), b"bin").unwrap();

        let mut env = SimEnv {
            reg_import_deferred_until_reboot: true,
            ..Default::default()
        };
        env.services
            .insert("netfilter2".into(), ("system".into(), true, false));
        env.services
            .insert("MAFSvr".into(), ("auto".into(), true, false));
        env.services
            .insert("MiPlayCastService".into(), ("auto".into(), true, false));
        let exec = SimExecutor::new(env);

        let mut cfg_b2 = ServiceConfig::all_keep();
        cfg_b2.net_protect = ServiceMode::RemoveB2;
        cfg_b2.audio_cast = ServiceMode::RemoveB2;

        // 第 1 次应用 B2：sc delete 卸载 SCM 与注册表服务，文件移入保险箱
        apply_with_io(&ver, &[], &cfg_b2, false, &exec, &DiskStateStore).unwrap();
        assert!(exec.env.borrow().services.is_empty());
        assert!(exec.env.borrow().reg_only_services.is_empty());
        assert_eq!(load_state(&ver).deleted_services.len(), 3);

        // 第 2 次未重启连续应用 B2：
        // revert_with_io 执行 reg import 将键写回注册表（SCM 仍返回 1060），
        // 识别 RegistryOnly 后应沿用首次备份和运行态，删除注册表键。
        apply_with_io(&ver, &[], &cfg_b2, false, &exec, &DiskStateStore).unwrap();
        assert!(
            exec.env.borrow().reg_only_services.is_empty(),
            "未重启二次应用 B2 后注册表不得残留待重启复活的服务键: {:?}",
            exec.env.borrow().reg_only_services
        );
        assert!(exec.env.borrow().services.is_empty());
        let st2 = load_state(&ver);
        assert_eq!(
            st2.deleted_services.len(),
            3,
            "仍须完整记录已删除服务供后续还原"
        );
        assert!(st2.awaiting_reboot.is_empty());
        assert!(
            st2.service_records
                .values()
                .all(|record| record.was_running)
        );
        assert!(!ver.join(r"MiSmartShare\MAFSvr.exe").exists());
        assert!(!ver.join(r"Plugins\netfilter2").exists());

        // 第 3 次未重启切换 B2 -> B1：
        // revert 导入注册表键（RegistryOnly），B1 通过注册表将 Start 改为 disabled，再一键还原恢复为 auto！
        let mut cfg_b1 = ServiceConfig::all_keep();
        cfg_b1.audio_cast = ServiceMode::DisableB1;
        apply_with_io(&ver, &[], &cfg_b1, false, &exec, &DiskStateStore).unwrap();
        assert_eq!(
            exec.env
                .borrow()
                .reg_only_services
                .get("MAFSvr")
                .map(|v| v.0.as_str()),
            Some("disabled")
        );
        assert_eq!(
            load_state(&ver)
                .disabled_services
                .get("MAFSvr")
                .map(String::as_str),
            Some("auto")
        );

        let rev = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(
            rev.failures.is_empty(),
            "切换后完整还原不应失败: {:?}",
            rev.failures
        );
        assert_eq!(rev.remaining.awaiting_reboot.len(), 3);
        assert_eq!(
            load_state(&ver).awaiting_reboot,
            rev.remaining.awaiting_reboot
        );
        assert!(
            rev.remaining
                .service_records
                .values()
                .all(|record| record.was_running)
        );
        assert_eq!(
            exec.env
                .borrow()
                .reg_only_services
                .get("MAFSvr")
                .map(|v| v.0.as_str()),
            Some("auto")
        );
        assert!(ver.join(r"MiSmartShare\MAFSvr.exe").is_file());

        exec.clear_calls();
        let before_reboot = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert_eq!(before_reboot.remaining.awaiting_reboot.len(), 3);
        assert!(before_reboot.failures.is_empty());
        // 模拟重启后 SCM 已加载，其中一项服务已经自启。
        {
            let mut env = exec.env.borrow_mut();
            for (name, (mode, _)) in std::mem::take(&mut env.reg_only_services) {
                let running = name == "MiPlayCastService";
                env.services.insert(name, (mode, running, false));
            }
        }
        let after_reboot = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(
            after_reboot.failures.is_empty(),
            "{:?}",
            after_reboot.failures
        );
        assert!(after_reboot.remaining.is_empty());
        assert!(exec.env.borrow().services.values().all(|v| v.1));
        assert_eq!(exec.env.borrow().services["netfilter2"].0, "system");
        assert!(
            !exec
                .calls()
                .iter()
                .any(|(t, a)| *t == SystemTool::Reg && a[0] == "import")
        );
        assert_eq!(
            exec.calls()
                .iter()
                .filter(|(t, a)| *t == SystemTool::Sc && a[0] == "start")
                .count(),
            2
        );

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn service_restore_conflicts_preserve_external_config_and_rollback() {
        for mode in [ServiceMode::DisableB1, ServiceMode::RemoveB2] {
            let ver = make_temp_version_dir("service_restore_conflict");
            let mut env = SimEnv::default();
            env.services
                .insert("netfilter2".into(), ("system".into(), true, false));
            let exec = SimExecutor::new(env);
            let mut cfg = ServiceConfig::all_keep();
            cfg.net_protect = mode;
            apply_with_io(&ver, &[], &cfg, false, &exec, &DiskStateStore).unwrap();
            exec.env
                .borrow_mut()
                .services
                .insert("netfilter2".into(), ("auto".into(), false, false));
            exec.clear_calls();
            let outcome = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
            assert!(!outcome.failures.is_empty());
            assert!(!load_state(&ver).is_empty());
            assert_eq!(
                exec.env.borrow().services["netfilter2"],
                ("auto".into(), false, false)
            );
            assert!(
                !exec
                    .calls()
                    .iter()
                    .any(|(_, a)| matches!(a[0].as_str(), "start" | "config" | "import"))
            );
            let _ = fs::remove_dir_all(ver.parent().unwrap());
        }
    }

    #[test]
    fn task_restore_crash_does_not_claim_a_replaced_definition() {
        let ver = make_temp_version_dir("task_restore_conflict");
        let tn = r"\XiaomiPCHostTask";
        let old = normalize_task_xml_to_utf16le(&sample_mismatched_schtasks_xml()).unwrap();
        let mut env = SimEnv::default();
        env.tasks.insert(tn.into(), (old.clone(), false));
        let exec = SimExecutor::new(env);
        let mut cfg = ServiceConfig::all_keep();
        cfg.aux_plugins_task = ServiceMode::RemoveB2;
        apply_with_io(&ver, &[], &cfg, false, &exec, &DiskStateStore).unwrap();
        assert!(revert_with_io(&ver, false, &exec, &FaultStateStore::fail_on(2)).is_err());
        assert!(exec.env.borrow().tasks.contains_key(tn));
        assert!(
            exec.calls()
                .iter()
                .any(|(_, a)| a[0] == "/Create" && !a.iter().any(|x| x == "/F"))
        );
        let newer =
            b"<Task><Actions><Exec><Command>other</Command></Exec></Actions></Task>".to_vec();
        exec.env
            .borrow_mut()
            .tasks
            .insert(tn.into(), (newer.clone(), false));
        exec.clear_calls();
        let conflict = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(!conflict.failures.is_empty());
        assert_eq!(conflict.remaining.deleted_tasks, vec![tn]);
        assert_eq!(exec.env.borrow().tasks[tn].0, newer);
        exec.env.borrow_mut().tasks.insert(tn.into(), (old, false));
        let retry = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(retry.failures.is_empty());
        assert!(retry.remaining.is_empty());
        assert!(!exec.calls().iter().any(|(_, a)| a[0] == "/Create"));
        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_dist_handoff_covers_handoff_svc_and_handoff_dir_while_protecting_sdk() {
        let ver = make_temp_version_dir("dist_handoff_real_path");
        fs::create_dir_all(ver.join(r"MiSmartShare\handoff")).unwrap();
        fs::write(ver.join(r"MiSmartShare\handoff\handoff_svc.exe"), b"svc").unwrap();
        fs::write(
            ver.join(r"MiSmartShare\handoff\dist_handoff_srv.dll"),
            b"srvdll",
        )
        .unwrap();
        fs::write(ver.join(r"MiSmartShare\dist_handoff_sys_sdk.dll"), b"sdk").unwrap();

        let mut env = SimEnv::default();
        env.services
            .insert("handoff_service".into(), ("auto".into(), true, false));
        let exec = SimExecutor::new(env);

        // 1. B1 禁用必须同时对 handoff_svc.exe 写入 IFEO
        let mut cfg_b1 = ServiceConfig::all_keep();
        cfg_b1.dist_handoff = ServiceMode::DisableB1;
        apply_with_io(&ver, &[], &cfg_b1, false, &exec, &DiskStateStore).unwrap();
        assert!(exec.env.borrow().ifeo.contains_key("handoff_svc.exe"));
        assert!(ver.join(r"MiSmartShare\handoff\handoff_svc.exe").is_file());

        // 2. B2 移除必须把 MiSmartShare\handoff 整目录移入保险箱，同时完整保留静态导入 SDK
        let mut cfg_b2 = ServiceConfig::all_keep();
        cfg_b2.dist_handoff = ServiceMode::RemoveB2;
        apply_with_io(&ver, &[], &cfg_b2, false, &exec, &DiskStateStore).unwrap();
        assert!(!exec.env.borrow().services.contains_key("handoff_service"));
        assert!(!ver.join(r"MiSmartShare\handoff").exists());
        assert!(ver.join(r"MiSmartShare\dist_handoff_sys_sdk.dll").is_file());

        // 3. 完整还原后 MiSmartShare\handoff\handoff_svc.exe 等文件逐字节恢复
        let rev = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(rev.failures.is_empty());
        assert_eq!(
            fs::read(ver.join(r"MiSmartShare\handoff\handoff_svc.exe")).unwrap(),
            b"svc"
        );
        assert_eq!(
            fs::read(ver.join(r"MiSmartShare\handoff\dist_handoff_srv.dll")).unwrap(),
            b"srvdll"
        );

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_micont_health_detection_and_repair_all_states() {
        let ver = make_temp_version_dir("micont_repair");
        fs::write(ver.join(r"MiSmartShare\micont_service.exe"), b"micont").unwrap();

        // 场景 1：micont_service 缺失 (1060) + MiService 存在 -> 重建 delayed-auto + depend= MiService + 启动
        let mut env1 = SimEnv::default();
        env1.services
            .insert("MiService".into(), ("auto".into(), true, false));
        let exec1 = SimExecutor::new(env1);
        assert_eq!(detect_micont_health_with_io(&exec1), MicontHealth::Missing);
        let logs1 = repair_micont_service_with_io(&ver, &exec1).unwrap();
        assert!(
            logs1
                .iter()
                .any(|l| l.contains("已重建服务 micont_service"))
        );
        assert_eq!(
            detect_micont_health_with_io(&exec1),
            MicontHealth::HealthyRunning {
                start_mode: "delayed-auto".into(),
                depends_mi_service: true,
                mi_service_usable: true,
            }
        );

        // 场景 2：micont_service 虽在运行但注册表带有 DeleteFlag=1（官方 60s 安装超时自删隐患）
        let mut env2 = SimEnv::default();
        env2.services
            .insert("MiService".into(), ("auto".into(), true, false));
        env2.services
            .insert("micont_service".into(), ("auto".into(), true, false));
        env2.reg_delete_flags.insert("micont_service".into());
        let exec2 = SimExecutor::new(env2);
        assert_eq!(
            detect_micont_health_with_io(&exec2),
            MicontHealth::MarkedForDelete { running: true }
        );
        let logs2 = repair_micont_service_with_io(&ver, &exec2).unwrap();
        assert!(logs2.iter().any(|l| l.contains("原待删标记已释放")));
        assert!(detect_micont_health_with_io(&exec2).is_optimal());

        // 场景 3：已安装但被禁用 -> sc config 改为 delayed-auto + depend= MiService 并启动
        let mut env3 = SimEnv::default();
        env3.services
            .insert("MiService".into(), ("auto".into(), true, false));
        env3.services
            .insert("micont_service".into(), ("disabled".into(), false, false));
        let exec3 = SimExecutor::new(env3);
        assert_eq!(
            detect_micont_health_with_io(&exec3),
            MicontHealth::Disabled {
                depends_mi_service: false
            }
        );
        repair_micont_service_with_io(&ver, &exec3).unwrap();
        assert!(detect_micont_health_with_io(&exec3).is_optimal());

        // 场景 4：PendingReboot 不得删除受保护服务键，必须给出重启提示报错
        let mut env4 = SimEnv::default();
        env4.reg_only_services
            .insert("micont_service".into(), ("auto".into(), false));
        let exec4 = SimExecutor::new(env4);
        assert_eq!(
            detect_micont_health_with_io(&exec4),
            MicontHealth::PendingReboot {
                start_mode: "auto".into()
            }
        );
        assert!(repair_micont_service_with_io(&ver, &exec4).is_err());
        assert!(
            exec4
                .env
                .borrow()
                .reg_only_services
                .contains_key("micont_service"),
            "安全护栏：绝不可删除受保护服务 micont_service 注册表键"
        );
        // 双重确认安全护栏拒绝直接删除 micont_service
        assert!(exec4.delete_service_reg_key("micont_service").is_err());

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn test_real_windows_netfilter2_query_does_not_fail_to_parse() {
        let q = query_service_info(&RealSystemExecutor, "netfilter2");
        assert!(
            !matches!(q, ServiceQuery::Error(_)),
            "真实环境查询 netfilter2 不应解析失败: {q:?}"
        );
    }

    #[test]
    fn review_no_cross_version_restore() {
        let old = make_temp_version_dir("crossver");
        let root = old.parent().unwrap();
        let new = root.join("6.0.0.40");
        let mut cfg = ServiceConfig::all_keep();
        cfg.app_store_bundle = ServiceMode::RemoveB2;
        fs::write(old.join("XaAppStore.exe"), b"from-old").unwrap();

        apply(&old, &[], &cfg, true).unwrap();
        assert!(!old.join("XaAppStore.exe").exists());
        assert_eq!(load_state(&old).source_version.as_deref(), Some("6.0.0.39"));

        fs::create_dir_all(&new).unwrap();
        fs::write(new.join("XaAppStore.exe"), b"from-new").unwrap();
        let err = revert(&new, true).unwrap_err();
        assert!(format!("{err:#}").contains("跨版本"));
        assert_eq!(
            fs::read_to_string(new.join("XaAppStore.exe")).unwrap(),
            "from-new",
            "跨版本还原绝不可覆盖新版文件"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn review_purge_should_not_block_reapply() {
        let ver = make_temp_version_dir("purge_reapply");
        let mut cfg = ServiceConfig::all_keep();
        cfg.app_store_bundle = ServiceMode::RemoveB2;
        fs::write(ver.join("XaAppStore.exe"), b"dummy").unwrap();

        apply(&ver, &[], &cfg, true).unwrap();
        purge_vault(&ver).unwrap();
        preflight_vault_and_state(&ver).unwrap();
        apply(&ver, &[], &cfg, true).unwrap();

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn review_offline_reapply_never_moves_siblings() {
        let ver = make_temp_version_dir("second_cleanup");
        let root = ver.parent().unwrap();
        let old = root.join("5.3.2.401");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("marker"), b"fixture").unwrap();

        let mut cfg = ServiceConfig::all_keep();
        cfg.disk_cleanup = ServiceMode::RemoveB2;

        for _ in 1..=2 {
            apply(&ver, std::slice::from_ref(&old), &cfg, true).unwrap();
            assert_eq!(fs::read(old.join("marker")).unwrap(), b"fixture");
        }

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn review_b1_preserves_already_disabled_task_and_custom_ifeo() {
        let ver = make_temp_version_dir("b1_preserve");
        let disabled_task_xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Task version=\"1.2\"><Settings><Enabled>false</Enabled></Settings></Task>";

        let mut env = SimEnv::default();
        env.tasks.insert(
            "\\XiaomiPCHostTask".into(),
            (disabled_task_xml.to_vec(), true),
        );
        env.services
            .insert("PcyybAssistant".into(), ("disabled".into(), false, false));
        env.ifeo
            .insert("XaAppStore.exe".into(), r"C:\Tools\custom_dbg.exe".into());
        let exec = SimExecutor::new(env);

        let mut cfg = ServiceConfig::all_keep();
        cfg.aux_plugins_task = ServiceMode::DisableB1;
        cfg.app_store_bundle = ServiceMode::DisableB1;

        apply_with_io(&ver, &[], &cfg, false, &exec, &DiskStateStore).unwrap();
        let st = load_state(&ver);
        assert!(
            !st.disabled_tasks.iter().any(|t| t == "\\XiaomiPCHostTask"),
            "原本已禁用的计划任务不应纳入还原列表"
        );
        assert!(
            !st.disabled_services.contains_key("PcyybAssistant"),
            "原本已禁用且停止的服务不应纳入还原列表"
        );
        assert_eq!(
            exec.env
                .borrow()
                .ifeo
                .get("XaAppStore.exe")
                .map(String::as_str),
            Some(IFEO_SILENT_STUB)
        );
        assert_eq!(
            st.orig_ifeo_debuggers
                .get("XaAppStore.exe")
                .map(String::as_str),
            Some(r"C:\Tools\custom_dbg.exe")
        );

        let rev = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(rev.failures.is_empty());
        assert!(
            exec.env.borrow().tasks["\\XiaomiPCHostTask"].1,
            "原本已禁用的计划任务还原后必须保持禁用"
        );
        assert_eq!(
            exec.env
                .borrow()
                .ifeo
                .get("XaAppStore.exe")
                .map(String::as_str),
            Some(r"C:\Tools\custom_dbg.exe"),
            "B1 还原必须精准恢复先前存在的自定义 IFEO Debugger"
        );

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn r2_legacy_vault_and_cross_version_preflight_block_overwrite() {
        let ver = make_temp_version_dir("r2_legacy");
        let root = ver.parent().unwrap();
        let vault = backup::vault_root_for(&ver);
        fs::create_dir_all(vault.join("files")).unwrap();
        fs::write(vault.join("files").join("XaAppStore.exe"), b"old-v1").unwrap();
        let legacy_state = ServicePruneState {
            source_version: None,
            vaulted_version_paths: vec!["XaAppStore.exe".into()],
            ..Default::default()
        };
        save_state_to_disk(&ver, &legacy_state).unwrap();

        let new = root.join("6.0.0.40");
        fs::create_dir_all(new.join("dist")).unwrap();
        fs::write(new.join("XaAppStore.exe"), b"new-v2").unwrap();
        fs::write(new.join("dist/index.html"), b"new-html").unwrap();
        fs::write(
            backup::backup_path(&new.join("dist/index.html")),
            b"old-html",
        )
        .unwrap();

        assert!(preflight_vault_and_state(&new).is_err());
        assert!(crate::ops::revert_all(Some(&new), true, true).is_err());
        assert_eq!(fs::read(new.join("XaAppStore.exe")).unwrap(), b"new-v2");
        assert_eq!(
            fs::read(new.join("dist/index.html")).unwrap(),
            b"new-html",
            "跨版本预检阻断时绝不能先回滚 A1 界面文件"
        );
        assert!(vault.join("files/XaAppStore.exe").is_file());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn r2_wal_and_same_version_conflicts_preserve_both_copies() {
        struct FailAfterMoveWal;
        impl StateStore for FailAfterMoveWal {
            fn save(&self, ver: &Path, st: &ServicePruneState) -> Result<()> {
                if !st.vaulted_version_paths.is_empty() && st.pending_ops.is_empty() {
                    bail!("simulated crash after move before final save");
                }
                save_state_to_disk(ver, st)
            }
        }
        struct FailBeforeMoveWal;
        impl StateStore for FailBeforeMoveWal {
            fn save(&self, ver: &Path, st: &ServicePruneState) -> Result<()> {
                if st
                    .pending_ops
                    .iter()
                    .any(|op| matches!(op, PendingOp::MoveToVault { .. }))
                {
                    save_state_to_disk(ver, st)?;
                    bail!("simulated crash after WAL before move");
                }
                save_state_to_disk(ver, st)
            }
        }

        // 1. WAL 在移出前记录 source_version，崩溃后再新版本还原必须被拦截
        let ver1 = make_temp_version_dir("r2_wal_after");
        let exec = SimExecutor::new(SimEnv::default());
        let mut cfg = ServiceConfig::all_keep();
        cfg.app_store_bundle = ServiceMode::RemoveB2;
        fs::write(ver1.join("XaAppStore.exe"), b"v1-bin").unwrap();
        assert!(apply_with_io(&ver1, &[], &cfg, true, &exec, &FailAfterMoveWal).is_err());
        assert_eq!(
            load_state(&ver1).source_version.as_deref(),
            Some("6.0.0.39")
        );
        let newer = ver1.parent().unwrap().join("6.0.0.40");
        fs::create_dir_all(&newer).unwrap();
        fs::write(newer.join("XaAppStore.exe"), b"v2-bin").unwrap();
        assert!(preflight_vault_and_state(&newer).is_err());
        let rev_new = revert_with_io(&newer, true, &exec, &DiskStateStore).unwrap();
        assert!(!rev_new.failures.is_empty());
        assert_eq!(fs::read(newer.join("XaAppStore.exe")).unwrap(), b"v2-bin");
        let _ = fs::remove_dir_all(ver1.parent().unwrap());

        // 2. WAL 写入但尚未移动时保险箱已有同名旧副本，恢复时绝不可覆盖现存文件
        let ver2 = make_temp_version_dir("r2_wal_before");
        let src = ver2.join("XaAppStore.exe");
        let bak = backup::vault_root_for(&ver2).join("files/XaAppStore.exe");
        fs::create_dir_all(bak.parent().unwrap()).unwrap();
        fs::write(&bak, b"stale").unwrap();
        fs::write(&src, b"live").unwrap();
        assert!(apply_with_io(&ver2, &[], &cfg, true, &exec, &FailBeforeMoveWal).is_err());
        let rev_same = revert_with_io(&ver2, true, &exec, &DiskStateStore).unwrap();
        assert!(!rev_same.failures.is_empty());
        assert_eq!(fs::read(&src).unwrap(), b"live");
        assert_eq!(fs::read(&bak).unwrap(), b"stale");
        let _ = fs::remove_dir_all(ver2.parent().unwrap());

        // 3. 同版本修复重新生成同名文件 + B1 插件冲突均保留双方副本
        let ver3 = make_temp_version_dir("r2_recreated");
        fs::write(ver3.join("XaAppStore.exe"), b"first").unwrap();
        apply_with_io(&ver3, &[], &cfg, true, &exec, &DiskStateStore).unwrap();
        fs::write(ver3.join("XaAppStore.exe"), b"repaired").unwrap();
        let rev3 = revert_with_io(&ver3, true, &exec, &DiskStateStore).unwrap();
        assert!(!rev3.failures.is_empty());
        assert_eq!(fs::read(ver3.join("XaAppStore.exe")).unwrap(), b"repaired");
        assert_eq!(
            fs::read(backup::vault_root_for(&ver3).join("files/XaAppStore.exe")).unwrap(),
            b"first"
        );

        let mut cfg_b1 = ServiceConfig::all_keep();
        cfg_b1.net_protect = ServiceMode::DisableB1;
        let plugin = ver3.join("Plugins/PluginNetProtect.dll");
        let dis = ver3.join("Plugins/PluginNetProtect.dll.disabled");
        fs::write(&plugin, b"live-dll").unwrap();
        fs::write(&dis, b"other-disabled").unwrap();
        assert!(apply_with_io(&ver3, &[], &cfg_b1, true, &exec, &DiskStateStore).is_err());
        assert_eq!(fs::read(&plugin).unwrap(), b"live-dll");
        assert_eq!(fs::read(&dis).unwrap(), b"other-disabled");
        let _ = fs::remove_dir_all(ver3.parent().unwrap());
    }

    #[test]
    fn r2_purge_corrupt_state_and_post_purge_revert_message() {
        let ver = make_temp_version_dir("r2_purge");
        let vault = backup::vault_root_for(&ver);
        let mut cfg = ServiceConfig::all_keep();
        cfg.app_store_bundle = ServiceMode::RemoveB2;
        fs::write(ver.join("XaAppStore.exe"), b"bin").unwrap();
        apply(&ver, &[], &cfg, true).unwrap();
        let backed = vault.join("files/XaAppStore.exe");
        assert!(backed.is_file());

        // 损坏状态文件时清空保险箱必须报错并保留备份文件
        let sp = state_file_path(&vault);
        let valid_json = fs::read(&sp).unwrap();
        fs::write(&sp, b"{broken").unwrap();
        assert!(purge_vault(&ver).is_err());
        assert!(backed.is_file(), "状态解析失败时绝不可先删备份目录");

        // 恢复合法状态后清空保险箱：保留永久清理历史且不宣称全量还原
        fs::write(&sp, valid_json).unwrap();
        purge_vault(&ver).unwrap();
        let st = load_state(&ver);
        assert_eq!(st.purged_version_paths, vec!["XaAppStore.exe".to_string()]);
        fs::create_dir_all(ver.join("dist/static/js")).unwrap();
        let logs = crate::ops::revert_all(Some(&ver), true, true)
            .unwrap()
            .join("\n");
        assert!(!logs.contains("已完成全量还原"));

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn r2_task_settings_xml_and_b1_stop_failure_checks() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?><Task version="1.2"><Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers><Settings><Enabled>true</Enabled></Settings></Task>"#;
        assert_eq!(task_xml_indicates_disabled(xml), Some(false));

        struct StopFails(SimExecutor);
        impl SystemExecutor for StopFails {
            fn run(&self, tool: SystemTool, args: &[&str]) -> CmdResult {
                if matches!(tool, SystemTool::Sc) && args.first() == Some(&"stop") {
                    return CmdResult {
                        ok: false,
                        exit_code: Some(5),
                        stdout: Vec::new(),
                        stderr: b"access denied".to_vec(),
                    };
                }
                self.0.run(tool, args)
            }
            fn query_ifeo_debugger(&self, exe: &str) -> Result<Option<String>> {
                self.0.query_ifeo_debugger(exe)
            }
            fn set_ifeo_debugger(&self, exe: &str, value: Option<&str>) -> Result<bool> {
                self.0.set_ifeo_debugger(exe, value)
            }
            fn query_service_reg_key(&self, svc: &str) -> Result<Option<ServiceRegInfo>> {
                self.0.query_service_reg_key(svc)
            }
            fn set_service_reg_start_mode(&self, svc: &str, mode: &str) -> Result<()> {
                self.0.set_service_reg_start_mode(svc, mode)
            }
            fn delete_service_reg_key(&self, svc: &str) -> Result<()> {
                self.0.delete_service_reg_key(svc)
            }
            fn sleep_ms(&self, ms: u64) {
                self.0.sleep_ms(ms)
            }
        }

        let ver = make_temp_version_dir("r2_stop_fail");
        let mut env = SimEnv::default();
        env.services
            .insert("netfilter2".into(), ("auto".into(), true, false));
        let exec = StopFails(SimExecutor::new(env));
        let mut cfg = ServiceConfig::all_keep();
        cfg.net_protect = ServiceMode::DisableB1;
        let res = apply_with_io(&ver, &[], &cfg, false, &exec, &DiskStateStore);
        assert!(res.is_err());
        assert!(load_state(&ver).stopped_services.is_empty());

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_repair_micont_never_adds_disabled_miservice_dependency() {
        let ver = make_temp_version_dir("micont_disabled_sso");
        fs::write(ver.join(r"MiSmartShare\micont_service.exe"), b"micont").unwrap();

        // 1. micont_service 缺失 (1060) 且 MiService 处于 disabled -> 重建不得写入 depend= MiService
        let mut env1 = SimEnv::default();
        env1.services
            .insert("MiService".into(), ("disabled".into(), false, false));
        let exec1 = SimExecutor::new(env1);
        repair_micont_service_with_io(&ver, &exec1).unwrap();
        assert!(
            exec1
                .env
                .borrow()
                .reg_depends
                .get("micont_service")
                .map(|d| d.is_empty())
                .unwrap_or(true),
            "MiService 已禁用时绝不可把 MiService 写入 micont_service 依赖"
        );
        assert!(detect_micont_health_with_io(&exec1).is_optimal());

        // 2. micont_service 原先依赖 MiService，后来 MiService 被禁用 -> 检测为异常并可通过修复剥离依赖
        let mut env2 = SimEnv::default();
        env2.services
            .insert("MiService".into(), ("disabled".into(), false, false));
        env2.services.insert(
            "micont_service".into(),
            ("delayed-auto".into(), true, false),
        );
        env2.reg_depends
            .insert("micont_service".into(), vec!["MiService".into()]);
        let exec2 = SimExecutor::new(env2);
        let before = detect_micont_health_with_io(&exec2);
        assert!(before.is_broken());
        assert!(!before.is_optimal());
        let logs2 = repair_micont_service_with_io(&ver, &exec2).unwrap();
        assert!(
            logs2
                .iter()
                .any(|l| l.contains("已剥离不可用的 MiService 依赖"))
        );
        assert!(
            exec2
                .env
                .borrow()
                .reg_depends
                .get("micont_service")
                .map(|d| d.is_empty())
                .unwrap_or(true)
        );
        assert!(detect_micont_health_with_io(&exec2).is_optimal());

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[test]
    fn test_pre_suspended_originally_running_services_preserved_in_b1_b2_and_revert() {
        let ver = make_temp_version_dir("presuspended_was_running");
        fs::write(ver.join(r"MiSmartShare\MiPlayCastService.exe"), b"cast").unwrap();
        fs::write(ver.join(r"MiSmartShare\MAFSvr.exe"), b"maf").unwrap();
        fs::create_dir_all(ver.join(r"MiSmartShare\handoff")).unwrap();
        fs::write(ver.join(r"MiSmartShare\handoff\handoff_svc.exe"), b"ho").unwrap();

        let mut env = SimEnv::default();
        // 模拟 SubtreeServiceSuspension 已提前临时停服：SCM 实态均为 stopped，
        // 但 handoff_service 与 MiPlayCastService 原本处于运行态，而 MAFSvr 原本就已停止。
        env.services
            .insert("handoff_service".into(), ("auto".into(), false, false));
        env.services
            .insert("MiPlayCastService".into(), ("auto".into(), false, false));
        env.services
            .insert("MAFSvr".into(), ("demand".into(), false, false));
        let exec = SimExecutor::new(env);

        let mut cfg = ServiceConfig::all_keep();
        cfg.dist_handoff = ServiceMode::RemoveB2;
        cfg.audio_cast = ServiceMode::DisableB1;

        let mut runtime_ctx = ApplyRuntimeContext::default();
        runtime_ctx
            .originally_running_services
            .insert("handoff_service".into());
        runtime_ctx
            .originally_running_services
            .insert("miplaycastservice".into());
        runtime_ctx.kill_all_in_version_dir = true;

        apply_with_io_and_ctx(&ver, &[], &cfg, false, &runtime_ctx, &exec, &DiskStateStore)
            .unwrap();

        let st = load_state(&ver);
        assert!(
            st.service_records["handoff_service"].was_running,
            "预先临时停止的 B2 服务必须保留 was_running=true"
        );
        assert!(
            st.stopped_services
                .iter()
                .any(|s| s.eq_ignore_ascii_case("handoff_service"))
        );
        assert!(
            st.service_records["MiPlayCastService"].was_running,
            "预先临时停止的 B1 服务必须保留 was_running=true"
        );
        assert!(
            st.stopped_services
                .iter()
                .any(|s| s.eq_ignore_ascii_case("MiPlayCastService"))
        );
        assert!(
            !st.service_records["MAFSvr"].was_running,
            "原本就已停止的服务绝不可被误标为 was_running=true"
        );
        assert!(
            !st.stopped_services
                .iter()
                .any(|s| s.eq_ignore_ascii_case("MAFSvr"))
        );

        // 还原时应重启原运行态的 handoff_service 与 MiPlayCastService，但不启动原本已停的 MAFSvr
        let rev = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(rev.failures.is_empty(), "{:?}", rev.failures);
        let final_env = exec.env.borrow();
        assert!(final_env.services["handoff_service"].1);
        assert!(final_env.services["MiPlayCastService"].1);
        assert!(
            !final_env.services["MAFSvr"].1,
            "还原绝不可启动原本已停的 MAFSvr"
        );
        drop(final_env);

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn test_osd_b2_kill_all_breaks_external_respawn_by_moving_launcher_first_then_killing_utility()
    {
        use std::io::{BufRead, BufReader};
        use std::process::{Child, Command, Stdio};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct RealOsdKillExecutor {
            inner: SimExecutor,
            kill_calls: RefCell<usize>,
        }
        impl SystemExecutor for RealOsdKillExecutor {
            fn run(&self, tool: SystemTool, args: &[&str]) -> CmdResult {
                self.inner.run(tool, args)
            }
            fn query_ifeo_debugger(&self, exe: &str) -> Result<Option<String>> {
                self.inner.query_ifeo_debugger(exe)
            }
            fn set_ifeo_debugger(&self, exe: &str, debugger: Option<&str>) -> Result<bool> {
                self.inner.set_ifeo_debugger(exe, debugger)
            }
            fn query_service_reg_key(&self, svc: &str) -> Result<Option<ServiceRegInfo>> {
                self.inner.query_service_reg_key(svc)
            }
            fn set_service_reg_start_mode(&self, svc: &str, mode: &str) -> Result<()> {
                self.inner.set_service_reg_start_mode(svc, mode)
            }
            fn delete_service_reg_key(&self, svc: &str) -> Result<()> {
                self.inner.delete_service_reg_key(svc)
            }
            fn terminate_osd_utility_in_dir(
                &self,
                version_dir: &Path,
                exclusions: &crate::infra::process::TerminateExclusions,
            ) -> Result<crate::infra::process::TerminateExactReport> {
                *self.kill_calls.borrow_mut() += 1;
                crate::infra::process::terminate_exact_rel_exe_in_dir_excluding(
                    version_dir,
                    "OSDUtility.exe",
                    exclusions,
                )
            }
            fn sleep_ms(&self, ms: u64) {
                std::thread::sleep(std::time::Duration::from_millis(ms));
            }
        }

        let ver = make_temp_version_dir("osd_b2_respawn");
        let self_exe = std::env::current_exe().unwrap();
        let launcher_path = ver.join("OSDLauncher.exe");
        let utility_path = ver.join("OSDUtility.exe");
        fs::write(&launcher_path, b"fake-osd-launcher").unwrap();
        fs::copy(&self_exe, &utility_path).unwrap();

        let spawn_utility = |exe: &Path| -> Option<Child> {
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
                .ok()?;
            let stdout = child.stdout.take()?;
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).ok()?;
                if n == 0 {
                    return None;
                }
                if line.trim() == "READY" {
                    return Some(child);
                }
            }
        };

        // 模拟目录外的 MiDeviceService：只要 OSDLauncher.exe 仍在目录中，OSDUtility.exe 一退出就在 ~80ms 内重新拉起
        let stop_watcher = Arc::new(AtomicBool::new(false));
        let stop_flag = stop_watcher.clone();
        let watch_launcher = launcher_path.clone();
        let watch_utility = utility_path.clone();
        let initial_child = spawn_utility(&utility_path).expect("首次启动假 OSDUtility.exe 失败");
        let watcher = std::thread::spawn(move || {
            let mut current = Some(initial_child);
            while !stop_flag.load(Ordering::Relaxed) {
                let exited = match current.as_mut() {
                    Some(c) => matches!(c.try_wait(), Ok(Some(_))),
                    None => true,
                };
                if exited {
                    current = None;
                    std::thread::sleep(std::time::Duration::from_millis(80));
                    if !stop_flag.load(Ordering::Relaxed)
                        && watch_launcher.is_file()
                        && watch_utility.is_file()
                    {
                        current = spawn_utility(&watch_utility);
                    }
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
            if let Some(mut c) = current.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        });

        // 先验证外部重拉确实活跃：终止一次后，只要 launcher 仍在，OSDUtility.exe 会快速重拉
        let report = crate::infra::process::terminate_all_in_dir(
            &ver,
            &["OSDUtility.exe", "OSDLauncher.exe"],
        )
        .unwrap();
        assert!(!report.terminated.is_empty());
        // 等待重拉生效以模拟真实 200ms 竞态窗口
        for _ in 0..15 {
            if !crate::infra::process::list_running_in_dir(&ver, &["OSDUtility.exe"])
                .unwrap()
                .is_empty()
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(
            !crate::infra::process::list_running_in_dir(&ver, &["OSDUtility.exe"])
                .unwrap()
                .is_empty(),
            "移走 OSDLauncher.exe 前，模拟 MiDeviceService 应已重拉 OSDUtility.exe"
        );

        let mut cfg = ServiceConfig::all_keep();
        cfg.osd = ServiceMode::RemoveB2;
        let runtime_ctx = ApplyRuntimeContext {
            originally_running_services: BTreeSet::new(),
            kill_all_in_version_dir: true,
            process_kill_exclusions: crate::infra::process::TerminateExclusions::default(),
        };
        let exec = RealOsdKillExecutor {
            inner: SimExecutor::new(SimEnv::default()),
            kill_calls: RefCell::new(0),
        };
        let logs =
            apply_with_io_and_ctx(&ver, &[], &cfg, false, &runtime_ctx, &exec, &DiskStateStore)
                .unwrap();

        assert_eq!(*exec.kill_calls.borrow(), 1);
        assert!(!launcher_path.exists());
        assert!(!utility_path.exists());
        let vault_files = backup::vault_root_for(&ver).join("files");
        assert!(vault_files.join("OSDLauncher.exe").is_file());
        assert!(vault_files.join("OSDUtility.exe").is_file());
        assert!(
            logs.iter()
                .any(|l| l.contains("移出 OSDLauncher.exe 后精准结束根目录 OSDUtility.exe")),
            "{logs:?}"
        );
        // 确认不再复活
        std::thread::sleep(std::time::Duration::from_millis(160));
        assert!(
            crate::infra::process::list_running_in_dir(&ver, &["OSDUtility.exe"])
                .unwrap()
                .is_empty(),
            "移出 OSDLauncher.exe 并结束 OSDUtility.exe 后不应再复活"
        );
        let st = load_state(&ver);
        assert!(st.pending_ops.is_empty());
        assert!(
            st.vaulted_version_paths
                .iter()
                .any(|p| p.eq_ignore_ascii_case("OSDLauncher.exe"))
        );
        assert!(
            st.vaulted_version_paths
                .iter()
                .any(|p| p.eq_ignore_ascii_case("OSDUtility.exe"))
        );

        stop_watcher.store(true, Ordering::Relaxed);
        watcher.join().unwrap();
        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn test_osd_b2_launcher_failure_skips_utility_and_utility_termination_failure_aborts_preserving_revert()
     {
        use std::io::{BufRead, BufReader};
        use std::os::windows::fs::OpenOptionsExt;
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

        struct CountingOsdExec {
            inner: SimExecutor,
            kill_calls: RefCell<usize>,
        }
        impl SystemExecutor for CountingOsdExec {
            fn run(&self, tool: SystemTool, args: &[&str]) -> CmdResult {
                self.inner.run(tool, args)
            }
            fn query_ifeo_debugger(&self, exe: &str) -> Result<Option<String>> {
                self.inner.query_ifeo_debugger(exe)
            }
            fn set_ifeo_debugger(&self, exe: &str, debugger: Option<&str>) -> Result<bool> {
                self.inner.set_ifeo_debugger(exe, debugger)
            }
            fn query_service_reg_key(&self, svc: &str) -> Result<Option<ServiceRegInfo>> {
                self.inner.query_service_reg_key(svc)
            }
            fn set_service_reg_start_mode(&self, svc: &str, mode: &str) -> Result<()> {
                self.inner.set_service_reg_start_mode(svc, mode)
            }
            fn delete_service_reg_key(&self, svc: &str) -> Result<()> {
                self.inner.delete_service_reg_key(svc)
            }
            fn terminate_osd_utility_in_dir(
                &self,
                version_dir: &Path,
                exclusions: &crate::infra::process::TerminateExclusions,
            ) -> Result<crate::infra::process::TerminateExactReport> {
                *self.kill_calls.borrow_mut() += 1;
                crate::infra::process::terminate_exact_rel_exe_in_dir_excluding(
                    version_dir,
                    "OSDUtility.exe",
                    exclusions,
                )
            }
            fn sleep_ms(&self, _ms: u64) {}
        }

        // 子场景 A：移出 OSDLauncher.exe 失败时必须跳过 OSDUtility.exe，不尝试结束也不移出
        let ver_a = make_temp_version_dir("osd_b2_launcher_fail");
        let launcher_a = ver_a.join("OSDLauncher.exe");
        let utility_a = ver_a.join("OSDUtility.exe");
        fs::write(&launcher_a, b"launcher-a").unwrap();
        fs::write(&utility_a, b"utility-a").unwrap();
        let lock_launcher = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(1 | 2)
            .open(&launcher_a)
            .unwrap();
        let mut cfg = ServiceConfig::all_keep();
        cfg.osd = ServiceMode::RemoveB2;
        let runtime_ctx_a = ApplyRuntimeContext {
            originally_running_services: BTreeSet::new(),
            kill_all_in_version_dir: true,
            process_kill_exclusions: crate::infra::process::TerminateExclusions::default(),
        };
        let exec_a = CountingOsdExec {
            inner: SimExecutor::new(SimEnv::default()),
            kill_calls: RefCell::new(0),
        };
        let err_a = apply_with_io_and_ctx(
            &ver_a,
            &[],
            &cfg,
            false,
            &runtime_ctx_a,
            &exec_a,
            &DiskStateStore,
        )
        .unwrap_err();
        let msg_a = format!("{err_a:#}");
        assert!(msg_a.contains("跳过移出 OSDUtility.exe"), "{msg_a}");
        assert_eq!(*exec_a.kill_calls.borrow(), 0);
        assert!(launcher_a.is_file());
        assert!(utility_a.is_file());
        drop(lock_launcher);
        let _ = fs::remove_dir_all(ver_a.parent().unwrap());

        // 子场景 B：OSDLauncher.exe 已移入保险箱，但 OSDUtility.exe 被 SCM 排除集保护未能停止 ->
        // 绝不可继续移出 OSDUtility.exe 或报成功，且保留已移入 OSDLauncher.exe 的可还原记录
        let ver_b = make_temp_version_dir("osd_b2_utility_protected");
        let launcher_b = ver_b.join("OSDLauncher.exe");
        let utility_b = ver_b.join("OSDUtility.exe");
        fs::write(&launcher_b, b"launcher-b").unwrap();
        fs::copy(std::env::current_exe().unwrap(), &utility_b).unwrap();

        let mut child = Command::new(&utility_b)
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
        let mut g_util = ChildGuard(Some(child));

        let mut excl = crate::infra::process::TerminateExclusions::default();
        excl.excluded_canon_binaries.push((
            fs::canonicalize(&utility_b).unwrap(),
            "模拟 SCM 保护排除".into(),
        ));
        let runtime_ctx_b = ApplyRuntimeContext {
            originally_running_services: BTreeSet::new(),
            kill_all_in_version_dir: true,
            process_kill_exclusions: excl,
        };
        let exec_b = CountingOsdExec {
            inner: SimExecutor::new(SimEnv::default()),
            kill_calls: RefCell::new(0),
        };
        let err_b = apply_with_io_and_ctx(
            &ver_b,
            &[],
            &cfg,
            false,
            &runtime_ctx_b,
            &exec_b,
            &DiskStateStore,
        )
        .unwrap_err();
        let msg_b = format!("{err_b:#}");
        assert!(
            msg_b.contains("未能确认根目录 OSDUtility.exe 已停止"),
            "{msg_b}"
        );
        assert!(msg_b.contains("受 SCM 排除集保护跳过"), "{msg_b}");
        assert_eq!(*exec_b.kill_calls.borrow(), 1);
        assert!(
            g_util.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "受 SCM 排除集保护的 OSDUtility.exe 绝不可被强杀"
        );
        assert!(utility_b.is_file(), "未确认停止时绝不可移走 OSDUtility.exe");
        assert!(
            !launcher_b.exists(),
            "已先移出的 OSDLauncher.exe 在保险箱中"
        );
        let st_b = load_state(&ver_b);
        assert!(
            st_b.vaulted_version_paths
                .iter()
                .any(|p| p.eq_ignore_ascii_case("OSDLauncher.exe")),
            "必须保留 OSDLauncher.exe 的可还原记录"
        );
        assert!(
            !st_b
                .vaulted_version_paths
                .iter()
                .any(|p| p.eq_ignore_ascii_case("OSDUtility.exe"))
        );

        // 随后执行还原，应无损恢复 OSDLauncher.exe
        drop(g_util);
        let rev_b = revert_with_io(&ver_b, false, &exec_b, &DiskStateStore).unwrap();
        assert!(rev_b.failures.is_empty(), "{:?}", rev_b.failures);
        assert!(launcher_b.is_file());
        assert!(utility_b.is_file());
        let _ = fs::remove_dir_all(ver_b.parent().unwrap());
    }

    #[test]
    fn test_osd_b2_revert_does_not_restore_launcher_when_paired_utility_restore_fails() {
        let ver = make_temp_version_dir("osd_b2_revert_pair_guard");
        let vault_files = backup::vault_root_for(&ver).join("files");
        fs::create_dir_all(&vault_files).unwrap();
        fs::write(vault_files.join("OSDLauncher.exe"), b"launcher-backup").unwrap();
        fs::write(vault_files.join("OSDUtility.exe"), b"utility-backup").unwrap();

        let state = ServicePruneState {
            source_version: version_dir_name(&ver),
            vaulted_version_paths: vec!["OSDLauncher.exe".into(), "OSDUtility.exe".into()],
            ..Default::default()
        };
        save_state_to_disk(&ver, &state).unwrap();

        // 在目标位置放置同名冲突目录，制造 OSDUtility.exe 恢复失败
        let conflict_dir = ver.join("OSDUtility.exe");
        fs::create_dir_all(&conflict_dir).unwrap();

        let exec = SimExecutor::new(SimEnv::default());
        let rev1 = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(!rev1.failures.is_empty(), "应报 OSDUtility.exe 恢复失败");
        assert!(
            rev1.failures
                .iter()
                .any(|f| f.contains("暂缓恢复 OSDLauncher.exe")),
            "{:?}",
            rev1.failures
        );
        assert!(
            !ver.join("OSDLauncher.exe").exists(),
            "配对 OSDUtility.exe 恢复失败时绝不可先恢复 OSDLauncher.exe"
        );
        assert!(vault_files.join("OSDLauncher.exe").is_file());
        assert!(vault_files.join("OSDUtility.exe").is_file());
        let remaining = load_state(&ver);
        assert_eq!(remaining.vaulted_version_paths.len(), 2);

        // 清除冲突后重试还原：两者均应恢复成功
        fs::remove_dir(&conflict_dir).unwrap();
        let rev2 = revert_with_io(&ver, false, &exec, &DiskStateStore).unwrap();
        assert!(rev2.failures.is_empty(), "{:?}", rev2.failures);
        assert_eq!(
            fs::read(ver.join("OSDUtility.exe")).unwrap(),
            b"utility-backup"
        );
        assert_eq!(
            fs::read(ver.join("OSDLauncher.exe")).unwrap(),
            b"launcher-backup"
        );

        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }
}
