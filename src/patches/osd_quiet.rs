//! OSD 冗余监控兼容优化独立模块（严格限定小米电脑管家 6.0.2.47 + MiDeviceService 4.1.1.870）。
//!
//! ## 核实结论与职责边界
//! 1. **无厂商关闭监控开关**：只读反汇编 `MiDeviceServiceEntry.dll`（4.1.1.870）确认，`Run`、
//!    `JudgeActiveLoginStartMonitor` 与 `LogonHandler` 均无条件启动 `OSDMonitor::MonitorOSDUtility`，
//!    不存在可仅停用 OSD 监控的厂商配置；当 `OSDLauncher.exe` 被 B2 移出后，`retry_times` 永不递增
//!    并每 3 秒写入 `OSD is not running! retry_times: 0`。
//! 2. **厂商关闭弹窗开关 + 原厂等待分支**：只读反汇编 6.0.2.47 `OSDUtility.exe` 与
//!    `XiaomiPCManager2.WebViewContracts.dll` 确认，当前用户注册表
//!    `HKCU\Software\MI\OSD\Switch` 下的三项 `REG_DWORD`（`OsdSwitch`、`OsdCapsLock`、`OsdNumLock`）
//!    由 `OSDUtility.exe` 实时监听（`RegNotifyChangeKeyValue`）。全部置 `0` 可抑制全部 `LayerFrame`
//!    OSD 弹窗并保持正版 `OSDUtility.exe` 存活；若正版 `OSDUtility.exe` 成功拉起并持续常驻，
//!    预期可使 `MiDeviceService` 进入 `osd is running. MonitorOSDUtility wait INFINITE !` 阻塞分支
//!    以减少 3 秒轮询（监控线程并未停用，实际效果取决于原厂程序是否成功常驻并需后续通过日志/进程复查）。
//! 3. **严格分工与预写备份顺序（不重复实现文件恢复）**：
//!    - `OSDLauncher.exe` / `OSDUtility.exe` 的保留、从保险箱恢复（先 `OSDUtility.exe` 后 `OSDLauncher.exe`）
//!      与 `systray.exe` IFEO 清理均由后台既有 `svc-osd=0`（`ServiceMode::Keep`）链路负责；
//!    - 本模块提供无写入的 `prepare_switches` 与落盘后执行的 `commit_prepared_switches` 两阶段接口，
//!      确保调用方在首次修改 HKCU **之前**已将 `OsdQuietState` 原始备份落盘，写入中途失败或读回复核异常时
//!      均可凭落盘状态通过 `revert_switches` 无损恢复。
//! 4. **Fail-Closed 原则**：任何无法验证的平台、版本、签名、哈希、权限、跨用户 SID 或未知第三方配置一律
//!    拒绝启用或拒绝还原，不将未知当作正常。

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

pub const OSD_QUIET_STATE_SCHEMA: u32 = 1;
pub const SUPPORTED_PCMANAGER_VERSION: &str = "6.0.2.47";
pub const SUPPORTED_MIDEVICE_SERVICE_NAME: &str = "MiDeviceService";
pub const SUPPORTED_MIDEVICE_VERSION: &str = "4.1.1.870";
pub const SUPPORTED_PCMANAGER_APP_ID: u32 = 35;

pub const OSD_SWITCH_REG_SUBKEY: &str = r"Software\MI\OSD\Switch";
pub const OSD_SWITCH_VALUE_MAIN: &str = "OsdSwitch";
pub const OSD_SWITCH_VALUE_CAPSLOCK: &str = "OsdCapsLock";
pub const OSD_SWITCH_VALUE_NUMLOCK: &str = "OsdNumLock";
pub const OSD_SWITCH_VALUE_NAMES: [&str; 3] = [
    OSD_SWITCH_VALUE_MAIN,
    OSD_SWITCH_VALUE_CAPSLOCK,
    OSD_SWITCH_VALUE_NUMLOCK,
];

pub const OSD_LAUNCHER_EXE: &str = "OSDLauncher.exe";
pub const OSD_UTILITY_EXE: &str = "OSDUtility.exe";
pub const MIDEVICE_SERVICE_EXE: &str = "MiDeviceService.exe";
pub const MIDEVICE_ENTRY_DLL: &str = "MiDeviceServiceEntry.dll";

/// 已核实 4.1.1.870 `MiDeviceService.exe` / `MiDeviceServiceEntry.dll` 与 6.0.2.47 OSD 组件基线指纹。
pub const V411870_MIDEVICE_EXE_SIZE: u64 = 536_792;
pub const V411870_MIDEVICE_EXE_SHA256: &str =
    "5902ce797a75b706c32e10a41ccc46231759dcb86deca26caeca3094100c9a99";
pub const V411870_MIDEVICE_ENTRY_SIZE: u64 = 21_630_168;
pub const V411870_MIDEVICE_ENTRY_SHA256: &str =
    "df1da816dc425e284803be39f8fac17ad671088f2d13118611444855dd952083";
pub const V411870_MIDEVICE_PUBLISHER: &str = "Xiaomi Communications Co., Ltd.";

pub const V60247_OSD_LAUNCHER_SIZE: u64 = 435_288;
pub const V60247_OSD_LAUNCHER_SHA256: &str =
    "0fbf9560225edc94cd6244f7c42a79817ce52bd6d3b527e2b2ec12ad1d58b507";
pub const V60247_OSD_UTILITY_SIZE: u64 = 1_527_384;
pub const V60247_OSD_UTILITY_SHA256: &str =
    "18f9466ed85c0f6112989d14da43d055ab021a764926e3f37bacf646c602adca";
pub const V60247_OSD_PUBLISHER: &str = "北京小米智能科技有限公司";

const BETTER_MIPC_IFEO_STUB: &str = "systray.exe";
const VAULT_DIR_NAME: &str = "_bettermipc_vault";
const LEGACY_VAULT_DIR_NAME: &str = "_mipcm_slimmer_vault";
const PRUNE_STATE_FILE_NAME: &str = "service_prune_state.json";
const DEFAULT_MIDEVICE_LOG_PATH: &str =
    r"C:\ProgramData\MI\MiDeviceService\log\MiDeviceService_log.txt";
const LOG_TAIL_MAX_BYTES: u64 = 16 * 1024;

/// 可直接嵌入后台持久化 JSON 的 OSD 静默等待状态（如 `#[serde(default, skip_serializing_if = "Option::is_none")] pub osd_quiet: Option<OsdQuietState>`）。
/// 兼容旧 JSON，不向 `vault\files\` 写入任何额外文件，不影响既有清空/升级/半移入修复逻辑。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsdQuietState {
    pub schema: u32,
    pub source_version: String,
    pub midevice_version: String,
    /// 记录执行写入时的当前交互用户 SID，后续重应用或还原严格核验归属，拒绝跨用户改写他人 HKCU。
    pub owner_user_sid: String,
    /// 写入前 `HKCU\Software\MI\OSD\Switch` 键是否存在。
    pub key_existed_before: bool,
    /// 写入前的原值快照：`None` 表示该项原先不存在，`Some(v)` 表示原 `REG_DWORD` 值。
    pub orig_osd_switch: Option<u32>,
    pub orig_osd_caps_lock: Option<u32>,
    pub orig_osd_num_lock: Option<u32>,
}

/// OSD 正版二进制来源核验结论（仅只读检查，本模块绝不移动或恢复文件）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsdFilesSource {
    /// `OSDLauncher.exe` 与 `OSDUtility.exe` 均已在版本目录就绪并通过哈希与签章验证。
    LiveDir,
    /// 目标目录缺失（已由 B2 隔离），但同版本保险箱中已核实完整正版原件，可由后台 `svc-osd=0` 恢复。
    VaultRestorable,
    /// 缺失、已永久清空、跨版本、签名/哈希不符、存在冲突或保险箱无权限核验。
    Unavailable,
}

/// 门禁阻断原因（每一项均明确触发 fail closed）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsdGateBlocker {
    NonWindowsPlatform,
    OfflineFilesOnly,
    UnsupportedPcManagerVersion(String),
    MiDeviceServiceMissingOrInvalid(String),
    MiDeviceEntryMismatch(String),
    InstallPathMismatch {
        expected: String,
        registered: Option<String>,
    },
    VaultAccessDenied(String),
    OsdBinariesUnavailableOrTampered(String),
    ThirdPartyIfeoBlocked {
        exe: String,
        debugger: String,
    },
    CrossUserSessionMismatch {
        process_sid: String,
        console_user: String,
    },
    UnexpectedRegistryValueKind {
        name: String,
    },
    OwnerSidMismatch {
        expected: String,
        actual: String,
    },
    CrossVersionStateConflict {
        state_version: String,
        target_version: String,
    },
    UnsupportedStateSchema(u32),
}

impl OsdGateBlocker {
    pub fn describe(&self) -> String {
        match self {
            Self::NonWindowsPlatform => "当前非 Windows 平台，不支持 OSD 静默等待优化。".into(),
            Self::OfflineFilesOnly => {
                "离线副本模式无法核验本机 MiDeviceService 与当前用户注册表，仅在本机已登记安装上可用。"
                    .into()
            }
            Self::UnsupportedPcManagerVersion(ver) => format!(
                "当前目录版本为 {ver}，仅支持已核验的 {SUPPORTED_PCMANAGER_VERSION}。"
            ),
            Self::MiDeviceServiceMissingOrInvalid(reason) => {
                format!("MiDeviceService 4.1.1.870 门禁未通过：{reason}")
            }
            Self::MiDeviceEntryMismatch(reason) => {
                format!("MiDeviceServiceEntry.dll 身份或摘要校验未通过：{reason}")
            }
            Self::InstallPathMismatch {
                expected,
                registered,
            } => format!(
                "系统登记的 AppId={SUPPORTED_PCMANAGER_APP_ID} InstallPath（{}）与当前目标目录（{expected}）不一致，MiDeviceService 不会从当前目录拉起 OSDLauncher.exe。",
                registered.as_deref().unwrap_or("未找到")
            ),
            Self::VaultAccessDenied(path) => format!(
                "当前未提权，无法只读核验受保护保险箱中的 OSD 原件（{path}）；请以管理员身份核验后再启用。"
            ),
            Self::OsdBinariesUnavailableOrTampered(reason) => {
                format!("正版 OSDLauncher.exe / OSDUtility.exe 不可用或校验未通过：{reason}")
            }
            Self::ThirdPartyIfeoBlocked { exe, .. } => format!(
                "{exe} 存在第三方 IFEO 拦截，已保留原设置。"
            ),
            Self::CrossUserSessionMismatch { .. } =>
                "当前进程与活动桌面的用户不一致，无法修改 OSD 设置。".into(),
            Self::UnexpectedRegistryValueKind { name } => format!(
                "注册表 HKCU\\{OSD_SWITCH_REG_SUBKEY}\\{name} 值类型不是预期的 REG_DWORD，已拒绝改动。"
            ),
            Self::OwnerSidMismatch { .. } =>
                "OSD 备份属于其他用户，请以原用户身份还原。".into(),
            Self::CrossVersionStateConflict {
                state_version,
                target_version,
            } => format!(
                "既有 OSD 静默状态属于版本 {state_version}，与当前目标版本 {target_version} 不一致。"
            ),
            Self::UnsupportedStateSchema(v) => {
                format!("不支持的 OSD 静默状态结构版本 schema={v}，拒绝处理。")
            }
        }
    }
}

/// 当前 `HKCU\Software\MI\OSD\Switch` 三项值的只读快照。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsdSwitchSnapshot {
    pub key_exists: bool,
    pub osd_switch: Option<u32>,
    pub osd_caps_lock: Option<u32>,
    pub osd_num_lock: Option<u32>,
}

impl OsdSwitchSnapshot {
    pub fn all_zero(&self) -> bool {
        self.key_exists
            && self.osd_switch == Some(0)
            && self.osd_caps_lock == Some(0)
            && self.osd_num_lock == Some(0)
    }
}

/// 仅针对 `MiDeviceService_log.txt` 尾部 16 KiB 的只读观察，绝不修改日志，绝不将未知当正常。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsdLogObservation {
    WaitInfinite,
    PollingNotRunning { recent_warnings: usize },
    Unavailable,
}

/// 门禁探测结果：直接驱动 Slint 的 `osd-quiet-supported` 与 `osd-quiet-hint`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsdQuietSupport {
    pub supported: bool,
    pub hint: String,
    pub blockers: Vec<OsdGateBlocker>,
    pub osd_files_source: OsdFilesSource,
    pub current_switches: Option<OsdSwitchSnapshot>,
    pub log_hint: OsdLogObservation,
}

/// 单个注册表值的严格类型读取结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegDwordRead {
    Missing,
    Dword(u32),
    WrongKind,
}

/// 当前用户与活动控制台会话归属快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionIdentity {
    pub process_user_sid: String,
    /// 活动桌面会话解析出的用户 SID（若无法解析或无活动桌面会话则为 `None`，必须 fail closed）。
    pub console_user_sid: Option<String>,
    /// 用于可读错误信息的桌面会话标识（如 `HOST\User` 或 `<none>`）。
    pub console_user_display: String,
}

/// 外部系统依赖抽象，保证全部门禁、写入、复核与还原逻辑可在离线 Mock 环境中 100% 单测覆盖。
pub trait OsdQuietEnv {
    fn is_windows(&self) -> bool;
    fn query_service_image_path(&self, service_name: &str) -> Result<Option<String>>;
    fn query_file_version(&self, path: &Path) -> Result<String>;
    fn verify_authenticode_publisher(&self, path: &Path, expected_publisher: &str) -> Result<()>;
    fn query_pcmanager_install_path(&self, app_id: u32) -> Result<Option<PathBuf>>;
    fn query_ifeo_debugger(&self, exe: &str) -> Result<Option<String>>;
    fn query_session_identity(&self) -> Result<SessionIdentity>;
    fn read_hkcu_osd_switches(&self) -> Result<(bool, [RegDwordRead; 3])>;
    fn write_hkcu_osd_switches(&self, values: [u32; 3]) -> Result<()>;
    fn restore_hkcu_osd_switches(
        &self,
        key_existed_before: bool,
        values: [Option<u32>; 3],
    ) -> Result<()>;
    fn check_no_reparse_point(&self, path: &Path) -> Result<()>;
    fn midevice_log_path(&self) -> PathBuf {
        PathBuf::from(DEFAULT_MIDEVICE_LOG_PATH)
    }
    fn expected_midevice_exe_fingerprint(&self) -> (u64, String) {
        (
            V411870_MIDEVICE_EXE_SIZE,
            V411870_MIDEVICE_EXE_SHA256.to_string(),
        )
    }
    fn expected_midevice_entry_fingerprint(&self) -> (u64, String) {
        (
            V411870_MIDEVICE_ENTRY_SIZE,
            V411870_MIDEVICE_ENTRY_SHA256.to_string(),
        )
    }
    fn expected_osd_launcher_fingerprint(&self) -> (u64, String) {
        (
            V60247_OSD_LAUNCHER_SIZE,
            V60247_OSD_LAUNCHER_SHA256.to_string(),
        )
    }
    fn expected_osd_utility_fingerprint(&self) -> (u64, String) {
        (
            V60247_OSD_UTILITY_SIZE,
            V60247_OSD_UTILITY_SHA256.to_string(),
        )
    }
}

#[derive(Debug, Default, Deserialize)]
struct VaultPruneStateView {
    #[serde(default)]
    source_version: Option<String>,
    #[serde(default)]
    vaulted_version_paths: Vec<String>,
    #[serde(default)]
    purged_version_paths: Vec<String>,
    #[serde(default)]
    pending_ops: Vec<serde_json::Value>,
    #[serde(default)]
    pending_purge: Option<serde_json::Value>,
}

/// 供 `ops::detect_status` / GUI 刷新调用（严格只读、零副作用，无法核验即 fail closed）。
pub fn probe_support(
    version_dir: &Path,
    files_only: bool,
    existing_state: Option<&OsdQuietState>,
) -> OsdQuietSupport {
    probe_support_with(&RealOsdQuietEnv, version_dir, files_only, existing_state)
}

/// 启用 `opt_osd_quiet` 前的严格只读预检；不通过时返回明确中文错误，绝不产生副作用。
pub fn preflight_enable(
    version_dir: &Path,
    files_only: bool,
    existing_state: Option<&OsdQuietState>,
) -> Result<OsdQuietSupport> {
    preflight_enable_with(&RealOsdQuietEnv, version_dir, files_only, existing_state)
}

/// 还原 `OsdQuietState` 前的严格只读预检（版本、schema、用户 SID 归属、注册表值类型）。
pub fn preflight_revert(version_dir: &Path, files_only: bool, state: &OsdQuietState) -> Result<()> {
    preflight_revert_with(&RealOsdQuietEnv, version_dir, files_only, state)
}

/// 第一阶段（严格零写入）：执行全量只读门禁预检并采集 `HKCU\Software\MI\OSD\Switch` 原始备份快照。
///
/// **生产集成必须采用两阶段预写备份顺序**：
/// 1. 调用 `prepare_switches(...)` 获得 `(prepared_state, support)`（此时尚未修改任何 HKCU 键值）；
/// 2. 调用方立即将 `prepared_state` 写入并原子落盘至 `vault/background_opt_state.json`；
/// 3. 再调用 `commit_prepared_switches(..., &prepared_state)` 写入三项 `0` 并读回复核；
///    若第 3 步中途写入失败或读回复核异常，必须保留第 2 步已落盘的 `prepared_state` 以便调用 `revert_switches` 无损恢复；
/// 4. 第 3 步成功后，再由后台 `svc-osd=0` 按先 `OSDUtility.exe` 后 `OSDLauncher.exe` 的顺序恢复原厂文件。
///
/// **幂等性**：当 `existing_state` 为 `Some(prev)` 时，先校验归属与版本一致，原样返回首次原始备份，绝不覆写为 0。
pub fn prepare_switches(
    version_dir: &Path,
    files_only: bool,
    existing_state: Option<&OsdQuietState>,
) -> Result<(OsdQuietState, OsdQuietSupport)> {
    prepare_switches_with(&RealOsdQuietEnv, version_dir, files_only, existing_state)
}

/// 第二阶段（仅在调用方已将 `prepared_state` 持久化落盘后调用）：
/// 复核门禁与归属后，将 `HKCU\Software\MI\OSD\Switch` 三项写为 `REG_DWORD=0` 并读回复核。
///
/// 写入中途失败或读回复核失败时返回 `Err`，调用方必须保留磁盘上的 `prepared_state` 以便通过
/// `revert_switches` 恢复变更前状态。
pub fn commit_prepared_switches(
    version_dir: &Path,
    files_only: bool,
    prepared_state: &OsdQuietState,
) -> Result<Vec<String>> {
    commit_prepared_switches_with(&RealOsdQuietEnv, version_dir, files_only, prepared_state)
}

/// 单步便捷封装（等价于 `prepare_switches` + `commit_prepared_switches`）。
///
/// 注意：若写入中途失败或读回复核失败，单步接口无法在写入前替调用方持久化 `OsdQuietState`；
/// 生产引擎必须改用 `prepare_switches` -> 原子落盘 `OsdQuietState` -> `commit_prepared_switches` 顺序。
pub fn apply_switches(
    version_dir: &Path,
    files_only: bool,
    existing_state: Option<&OsdQuietState>,
) -> Result<(OsdQuietState, Vec<String>)> {
    apply_switches_with(&RealOsdQuietEnv, version_dir, files_only, existing_state)
}

/// 按 `OsdQuietState` 无损还原 `HKCU\Software\MI\OSD\Switch` 三项原值并读回复核。
/// 不删除或移动 OSD 二进制（若用户同时切回 B2/B1，由后台既有 `services::apply` 处理）。
/// 调用方仅在本函数返回 `Ok` 后才可清除磁盘上的 `OsdQuietState`；若返回 `Err` 必须保留状态以供重试恢复。
pub fn revert_switches(
    version_dir: &Path,
    files_only: bool,
    state: &OsdQuietState,
) -> Result<Vec<String>> {
    revert_switches_with(&RealOsdQuietEnv, version_dir, files_only, state)
}

pub fn probe_support_with<E: OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    files_only: bool,
    existing_state: Option<&OsdQuietState>,
) -> OsdQuietSupport {
    let mut blockers = Vec::new();

    if !env.is_windows() {
        blockers.push(OsdGateBlocker::NonWindowsPlatform);
        return build_support_result(
            blockers,
            OsdFilesSource::Unavailable,
            None,
            OsdLogObservation::Unavailable,
            existing_state,
        );
    }

    if files_only {
        blockers.push(OsdGateBlocker::OfflineFilesOnly);
        return build_support_result(
            blockers,
            OsdFilesSource::Unavailable,
            None,
            OsdLogObservation::Unavailable,
            existing_state,
        );
    }

    let log_hint = observe_midevice_log_tail(&env.midevice_log_path());
    // 1. 目标版本目录门禁（仅限 6.0.2.47，拒绝重解析点）
    let ver_name = version_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    if ver_name != SUPPORTED_PCMANAGER_VERSION {
        blockers.push(OsdGateBlocker::UnsupportedPcManagerVersion(
            ver_name.to_string(),
        ));
    }
    if let Err(err) = env.check_no_reparse_point(version_dir) {
        blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
            "目标目录安全检查失败：{err:#}"
        )));
    }

    // 2. MiDeviceService 4.1.1.870 服务、主程序版本/签名与 MiDeviceServiceEntry.dll 哈希/签名门禁
    check_midevice_service_gate(env, &mut blockers);

    // 3. HKLM AppId=35 InstallPath 与当前 version_dir 一致性门禁（确保 GetOSDPath 指向本目录）
    check_install_path_alignment(env, version_dir, &mut blockers);

    // 4. IFEO 门禁（仅允许无拦截或 BetterMiPC 自己的 systray.exe；拒绝第三方 IFEO）
    check_ifeo_gate(env, &mut blockers);

    // 5. 当前进程与活动桌面会话 SID 门禁 + 既有状态归属/版本核验
    let current_sid = check_session_and_state_gate(env, ver_name, existing_state, &mut blockers);
    let _ = current_sid;

    // 6. HKCU\Software\MI\OSD\Switch 值类型门禁（只接受缺失或 REG_DWORD）
    let current_switches = check_hkcu_switch_types(env, &mut blockers);

    // 7. 正版 OSDLauncher.exe / OSDUtility.exe 现用或保险箱可还原性与哈希/签名门禁（仅只读核验）
    let osd_files_source = if ver_name == SUPPORTED_PCMANAGER_VERSION {
        check_osd_binaries_gate(env, version_dir, &mut blockers)
    } else {
        OsdFilesSource::Unavailable
    };

    build_support_result(
        blockers,
        osd_files_source,
        current_switches,
        log_hint,
        existing_state,
    )
}

pub fn preflight_enable_with<E: OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    files_only: bool,
    existing_state: Option<&OsdQuietState>,
) -> Result<OsdQuietSupport> {
    let support = probe_support_with(env, version_dir, files_only, existing_state);
    if !support.supported {
        let reasons = support
            .blockers
            .iter()
            .map(OsdGateBlocker::describe)
            .collect::<Vec<_>>()
            .join("；");
        bail!("OSD 静默等待优化门禁未通过，已停止操作（未改动注册表或文件）：{reasons}");
    }
    Ok(support)
}

pub fn preflight_revert_with<E: OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    files_only: bool,
    state: &OsdQuietState,
) -> Result<()> {
    let mut blockers = Vec::new();
    if !env.is_windows() {
        blockers.push(OsdGateBlocker::NonWindowsPlatform);
    }
    if files_only {
        blockers.push(OsdGateBlocker::OfflineFilesOnly);
    }
    let ver_name = version_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    if state.schema != OSD_QUIET_STATE_SCHEMA {
        blockers.push(OsdGateBlocker::UnsupportedStateSchema(state.schema));
    }
    if !state.source_version.eq_ignore_ascii_case(ver_name) {
        blockers.push(OsdGateBlocker::CrossVersionStateConflict {
            state_version: state.source_version.clone(),
            target_version: ver_name.to_string(),
        });
    }
    if blockers.is_empty() {
        let _ = check_session_and_state_gate(env, ver_name, Some(state), &mut blockers);
        let _ = check_hkcu_switch_types(env, &mut blockers);
    }
    if !blockers.is_empty() {
        let reasons = blockers
            .iter()
            .map(OsdGateBlocker::describe)
            .collect::<Vec<_>>()
            .join("；");
        bail!("OSD 静默等待开关还原预检未通过，已停止还原并保留原状态：{reasons}");
    }
    Ok(())
}

pub fn prepare_switches_with<E: OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    files_only: bool,
    existing_state: Option<&OsdQuietState>,
) -> Result<(OsdQuietState, OsdQuietSupport)> {
    let support = preflight_enable_with(env, version_dir, files_only, existing_state)?;
    let session = env
        .query_session_identity()
        .context("读取当前交互用户 SID 失败")?;
    let before = support
        .current_switches
        .context("未能读取 HKCU\\Software\\MI\\OSD\\Switch 当前快照")?;

    // 严格零写入：幂等重应用保留首次启用前的原始备份值，绝不把备份覆写成 0。
    let prepared = if let Some(prev) = existing_state {
        if prev.schema != OSD_QUIET_STATE_SCHEMA {
            bail!(
                "既有 OSD 静默状态 schema={} 不受支持，已拒绝准备",
                prev.schema
            );
        }
        if !prev
            .midevice_version
            .eq_ignore_ascii_case(SUPPORTED_MIDEVICE_VERSION)
        {
            bail!(
                "既有 OSD 静默状态记录的 MiDeviceService 版本 ({}) 与当前支持版本 ({SUPPORTED_MIDEVICE_VERSION}) 不一致",
                prev.midevice_version
            );
        }
        if !prev
            .owner_user_sid
            .eq_ignore_ascii_case(&session.process_user_sid)
        {
            bail!("OSD 备份属于其他用户，请以原用户身份还原");
        }
        prev.clone()
    } else {
        OsdQuietState {
            schema: OSD_QUIET_STATE_SCHEMA,
            source_version: SUPPORTED_PCMANAGER_VERSION.to_string(),
            midevice_version: SUPPORTED_MIDEVICE_VERSION.to_string(),
            owner_user_sid: session.process_user_sid.clone(),
            key_existed_before: before.key_exists,
            orig_osd_switch: before.osd_switch,
            orig_osd_caps_lock: before.osd_caps_lock,
            orig_osd_num_lock: before.osd_num_lock,
        }
    };

    Ok((prepared, support))
}

pub fn commit_prepared_switches_with<E: OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    files_only: bool,
    prepared_state: &OsdQuietState,
) -> Result<Vec<String>> {
    if !prepared_state
        .midevice_version
        .eq_ignore_ascii_case(SUPPORTED_MIDEVICE_VERSION)
    {
        bail!(
            "待提交的 OSD 静默状态 MiDeviceService 版本 ({}) 与受支持版本 ({SUPPORTED_MIDEVICE_VERSION}) 不一致，已拒绝写入",
            prepared_state.midevice_version
        );
    }
    let support = preflight_enable_with(env, version_dir, files_only, Some(prepared_state))?;

    env.write_hkcu_osd_switches([0, 0, 0]).context(
        "写入 HKCU\\Software\\MI\\OSD\\Switch 三项开关失败（可能已发生部分写入）；请保留已落盘的 OsdQuietState 备份以便通过 revert_switches 无损还原",
    )?;

    let (after_exists, after_reads) = env.read_hkcu_osd_switches().context(
        "写入 HKCU\\Software\\MI\\OSD\\Switch 后读回复核失败；请保留已落盘的 OsdQuietState 备份以便通过 revert_switches 无损还原",
    )?;
    let verified = after_exists
        && after_reads
            == [
                RegDwordRead::Dword(0),
                RegDwordRead::Dword(0),
                RegDwordRead::Dword(0),
            ];
    if !verified {
        bail!(
            "写入 HKCU\\Software\\MI\\OSD\\Switch 后读回复核不一致（key_exists={after_exists}, values={after_reads:?}）；请保留已落盘的 OsdQuietState 备份以便通过 revert_switches 无损还原"
        );
    }

    let mut logs =
        vec!["✓ [OSD 静默兼容] 已保存当前用户原设置，关闭常规按键提示并核实写入结果。".to_string()];
    if support.osd_files_source == OsdFilesSource::VaultRestorable {
        logs.push("• 将从同版本保险箱恢复两个已验签的 OSD 文件。".into());
    }
    logs.push("• 仅预期减少每 3 秒一次的轮询，实际效果取决于原厂程序是否成功常驻。请稍后在「后台优化」复查 OSDUtility.exe 和日志。".into());
    Ok(logs)
}

pub fn apply_switches_with<E: OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    files_only: bool,
    existing_state: Option<&OsdQuietState>,
) -> Result<(OsdQuietState, Vec<String>)> {
    let (prepared, _support) = prepare_switches_with(env, version_dir, files_only, existing_state)?;
    let logs = commit_prepared_switches_with(env, version_dir, files_only, &prepared)?;
    Ok((prepared, logs))
}

pub fn revert_switches_with<E: OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    files_only: bool,
    state: &OsdQuietState,
) -> Result<Vec<String>> {
    preflight_revert_with(env, version_dir, files_only, state)?;

    let desired = [
        state.orig_osd_switch,
        state.orig_osd_caps_lock,
        state.orig_osd_num_lock,
    ];
    env.restore_hkcu_osd_switches(state.key_existed_before, desired).context(
        "还原 HKCU\\Software\\MI\\OSD\\Switch 原始开关失败；请保留磁盘上的 OsdQuietState 记录以便重试还原",
    )?;

    let (after_exists, after_reads) = env.read_hkcu_osd_switches().context(
        "还原后读回复核 HKCU\\Software\\MI\\OSD\\Switch 失败；请保留磁盘上的 OsdQuietState 记录以便重试还原",
    )?;
    let expected_reads = desired.map(|opt| match opt {
        Some(v) => RegDwordRead::Dword(v),
        None => RegDwordRead::Missing,
    });
    if after_reads != expected_reads {
        bail!(
            "还原 HKCU\\Software\\MI\\OSD\\Switch 后读回复核不一致（预期={expected_reads:?}，实测={after_reads:?}）；请保留磁盘上的 OsdQuietState 记录以便重试还原"
        );
    }
    if state.key_existed_before && !after_exists {
        bail!(
            "还原后 HKCU\\Software\\MI\\OSD\\Switch 键意外缺失；请保留磁盘上的 OsdQuietState 记录以便重试还原"
        );
    }

    Ok(vec![
        "✓ [OSD 静默兼容] 已还原当前用户的原始设置并核实结果。".into(),
    ])
}

fn build_support_result(
    blockers: Vec<OsdGateBlocker>,
    osd_files_source: OsdFilesSource,
    current_switches: Option<OsdSwitchSnapshot>,
    log_hint: OsdLogObservation,
    existing_state: Option<&OsdQuietState>,
) -> OsdQuietSupport {
    let supported = blockers.is_empty();
    let hint = if supported {
        let source = match osd_files_source {
            OsdFilesSource::LiveDir => "原厂 OSD 已验签",
            OsdFilesSource::VaultRestorable => "可从同版本保险箱恢复已验签的 OSD",
            OsdFilesSource::Unavailable => "缺少 OSD 文件",
        };
        let note = if existing_state.is_some() && current_switches.is_some_and(|s| s.all_zero()) {
            "按键提示已关闭，可复查运行状态"
        } else {
            "启用前会备份原提示设置"
        };
        format!("{source}，{note}。")
    } else {
        blockers
            .iter()
            .map(OsdGateBlocker::describe)
            .collect::<Vec<_>>()
            .join(" ")
    };

    OsdQuietSupport {
        supported,
        hint,
        blockers,
        osd_files_source,
        current_switches,
        log_hint,
    }
}

fn check_midevice_service_gate<E: OsdQuietEnv>(env: &E, blockers: &mut Vec<OsdGateBlocker>) {
    let raw_image = match env.query_service_image_path(SUPPORTED_MIDEVICE_SERVICE_NAME) {
        Ok(Some(img)) => img,
        Ok(None) => {
            blockers.push(OsdGateBlocker::MiDeviceServiceMissingOrInvalid(
                "未找到已登记的 MiDeviceService 服务或缺少 ImagePath".into(),
            ));
            return;
        }
        Err(err) => {
            blockers.push(OsdGateBlocker::MiDeviceServiceMissingOrInvalid(format!(
                "只读查询服务注册表失败：{err:#}"
            )));
            return;
        }
    };

    let exe_path = match parse_service_exe_path(&raw_image) {
        Ok(p) => p,
        Err(err) => {
            blockers.push(OsdGateBlocker::MiDeviceServiceMissingOrInvalid(format!(
                "解析 MiDeviceService ImagePath 失败：{err:#}"
            )));
            return;
        }
    };

    if !exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(MIDEVICE_SERVICE_EXE))
    {
        blockers.push(OsdGateBlocker::MiDeviceServiceMissingOrInvalid(format!(
            "服务主程序文件名不符：{}",
            exe_path.display()
        )));
        return;
    }

    if let Err(err) = env.check_no_reparse_point(&exe_path) {
        blockers.push(OsdGateBlocker::MiDeviceServiceMissingOrInvalid(format!(
            "服务主程序路径安全检查失败：{err:#}"
        )));
        return;
    }
    if !exe_path.is_file() {
        blockers.push(OsdGateBlocker::MiDeviceServiceMissingOrInvalid(format!(
            "服务主程序不存在：{}",
            exe_path.display()
        )));
        return;
    }

    match env.query_file_version(&exe_path) {
        Ok(ver) if ver == SUPPORTED_MIDEVICE_VERSION => {}
        Ok(ver) => {
            blockers.push(OsdGateBlocker::MiDeviceServiceMissingOrInvalid(format!(
                "MiDeviceService.exe 版本为 {ver}，仅支持已核验的 {SUPPORTED_MIDEVICE_VERSION}"
            )));
            return;
        }
        Err(err) => {
            blockers.push(OsdGateBlocker::MiDeviceServiceMissingOrInvalid(format!(
                "读取 MiDeviceService.exe 版本失败：{err:#}"
            )));
            return;
        }
    }

    let (exp_exe_size, exp_exe_sha) = env.expected_midevice_exe_fingerprint();
    if let Err(err) = verify_exact_binary(
        env,
        &exe_path,
        exp_exe_size,
        &exp_exe_sha,
        V411870_MIDEVICE_PUBLISHER,
    ) {
        blockers.push(OsdGateBlocker::MiDeviceServiceMissingOrInvalid(format!(
            "MiDeviceService.exe 身份或摘要校验未通过：{err:#}"
        )));
        return;
    }

    let Some(svc_dir) = exe_path.parent() else {
        blockers.push(OsdGateBlocker::MiDeviceEntryMismatch(
            "无法定位 MiDeviceService 所在目录".into(),
        ));
        return;
    };
    let entry_dll = svc_dir.join(MIDEVICE_ENTRY_DLL);
    let (exp_entry_size, exp_entry_sha) = env.expected_midevice_entry_fingerprint();
    if let Err(err) = verify_exact_binary(
        env,
        &entry_dll,
        exp_entry_size,
        &exp_entry_sha,
        V411870_MIDEVICE_PUBLISHER,
    ) {
        blockers.push(OsdGateBlocker::MiDeviceEntryMismatch(format!("{err:#}")));
    }
}

fn check_install_path_alignment<E: OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    blockers: &mut Vec<OsdGateBlocker>,
) {
    match env.query_pcmanager_install_path(SUPPORTED_PCMANAGER_APP_ID) {
        Ok(Some(reg_dir)) => {
            if !same_dir_path(version_dir, &reg_dir) {
                blockers.push(OsdGateBlocker::InstallPathMismatch {
                    expected: version_dir.display().to_string(),
                    registered: Some(reg_dir.display().to_string()),
                });
            }
        }
        Ok(None) => {
            blockers.push(OsdGateBlocker::InstallPathMismatch {
                expected: version_dir.display().to_string(),
                registered: None,
            });
        }
        Err(err) => {
            blockers.push(OsdGateBlocker::InstallPathMismatch {
                expected: version_dir.display().to_string(),
                registered: Some(format!("查询失败: {err:#}")),
            });
        }
    }
}

fn check_ifeo_gate<E: OsdQuietEnv>(env: &E, blockers: &mut Vec<OsdGateBlocker>) {
    for exe in [OSD_LAUNCHER_EXE, OSD_UTILITY_EXE] {
        match env.query_ifeo_debugger(exe) {
            Ok(None) => {}
            Ok(Some(dbg)) if dbg.trim().eq_ignore_ascii_case(BETTER_MIPC_IFEO_STUB) => {}
            Ok(Some(dbg)) => {
                blockers.push(OsdGateBlocker::ThirdPartyIfeoBlocked {
                    exe: exe.to_string(),
                    debugger: dbg,
                });
            }
            Err(err) => {
                blockers.push(OsdGateBlocker::ThirdPartyIfeoBlocked {
                    exe: exe.to_string(),
                    debugger: format!("只读查询 IFEO 失败: {err:#}"),
                });
            }
        }
    }
}

fn check_session_and_state_gate<E: OsdQuietEnv>(
    env: &E,
    ver_name: &str,
    existing_state: Option<&OsdQuietState>,
    blockers: &mut Vec<OsdGateBlocker>,
) -> Option<String> {
    let session = match env.query_session_identity() {
        Ok(s) => s,
        Err(err) => {
            blockers.push(OsdGateBlocker::CrossUserSessionMismatch {
                process_sid: "<unknown>".into(),
                console_user: format!("会话归属核验失败: {err:#}"),
            });
            return None;
        }
    };

    if session.process_user_sid.trim().is_empty() {
        blockers.push(OsdGateBlocker::CrossUserSessionMismatch {
            process_sid: "<empty>".into(),
            console_user: session.console_user_display,
        });
        return None;
    }

    match &session.console_user_sid {
        Some(csid) if csid.eq_ignore_ascii_case(&session.process_user_sid) => {}
        _ => {
            blockers.push(OsdGateBlocker::CrossUserSessionMismatch {
                process_sid: session.process_user_sid.clone(),
                console_user: session.console_user_display.clone(),
            });
        }
    }

    if let Some(st) = existing_state {
        if st.schema != OSD_QUIET_STATE_SCHEMA {
            blockers.push(OsdGateBlocker::UnsupportedStateSchema(st.schema));
        }
        if !st.source_version.eq_ignore_ascii_case(ver_name) {
            blockers.push(OsdGateBlocker::CrossVersionStateConflict {
                state_version: st.source_version.clone(),
                target_version: ver_name.to_string(),
            });
        }
        if !st
            .owner_user_sid
            .eq_ignore_ascii_case(&session.process_user_sid)
        {
            blockers.push(OsdGateBlocker::OwnerSidMismatch {
                expected: st.owner_user_sid.clone(),
                actual: session.process_user_sid.clone(),
            });
        }
    }

    Some(session.process_user_sid)
}

fn check_hkcu_switch_types<E: OsdQuietEnv>(
    env: &E,
    blockers: &mut Vec<OsdGateBlocker>,
) -> Option<OsdSwitchSnapshot> {
    let (key_exists, reads) = match env.read_hkcu_osd_switches() {
        Ok(res) => res,
        Err(err) => {
            blockers.push(OsdGateBlocker::UnexpectedRegistryValueKind {
                name: format!("读取失败({err:#})"),
            });
            return None;
        }
    };
    let mut parsed = [None; 3];
    let mut valid = true;
    for (idx, (&name, read)) in OSD_SWITCH_VALUE_NAMES.iter().zip(reads.iter()).enumerate() {
        match *read {
            RegDwordRead::Missing => parsed[idx] = None,
            RegDwordRead::Dword(v) => parsed[idx] = Some(v),
            RegDwordRead::WrongKind => {
                valid = false;
                blockers.push(OsdGateBlocker::UnexpectedRegistryValueKind {
                    name: name.to_string(),
                });
            }
        }
    }
    if valid {
        Some(OsdSwitchSnapshot {
            key_exists,
            osd_switch: parsed[0],
            osd_caps_lock: parsed[1],
            osd_num_lock: parsed[2],
        })
    } else {
        None
    }
}

fn check_osd_binaries_gate<E: OsdQuietEnv>(
    env: &E,
    version_dir: &Path,
    blockers: &mut Vec<OsdGateBlocker>,
) -> OsdFilesSource {
    let (launcher_size, launcher_sha) = env.expected_osd_launcher_fingerprint();
    let (utility_size, utility_sha) = env.expected_osd_utility_fingerprint();
    let targets = [
        (OSD_LAUNCHER_EXE, launcher_size, launcher_sha.as_str()),
        (OSD_UTILITY_EXE, utility_size, utility_sha.as_str()),
    ];

    let mut live_present = [false; 2];
    for (idx, (name, exp_size, exp_sha)) in targets.iter().enumerate() {
        let live_path = version_dir.join(name);
        match fs::symlink_metadata(&live_path) {
            Ok(_) => {
                if let Err(err) =
                    verify_exact_binary(env, &live_path, *exp_size, exp_sha, V60247_OSD_PUBLISHER)
                {
                    blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                        "版本目录现用 {name} 校验失败：{err:#}"
                    )));
                    return OsdFilesSource::Unavailable;
                }
                live_present[idx] = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                live_present[idx] = false;
            }
            Err(e) => {
                blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                    "读取版本目录 {name} 元数据失败：{e}"
                )));
                return OsdFilesSource::Unavailable;
            }
        }
    }

    let vault = resolve_vault_root_readonly(version_dir);
    let vault_exists = match fs::symlink_metadata(&vault) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            blockers.push(OsdGateBlocker::VaultAccessDenied(
                vault.display().to_string(),
            ));
            return OsdFilesSource::Unavailable;
        }
        Err(e) => {
            blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                "读取保险箱目录元数据失败：{e}"
            )));
            return OsdFilesSource::Unavailable;
        }
    };

    let all_live = live_present[0] && live_present[1];
    if !vault_exists {
        if all_live {
            return OsdFilesSource::LiveDir;
        }
        blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(
            "版本目录缺少正版 OSD 组件且未找到保险箱备份，需先通过官方安装包修复。".into(),
        ));
        return OsdFilesSource::Unavailable;
    }

    if let Err(err) = env.check_no_reparse_point(&vault) {
        blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
            "保险箱目录安全检查失败：{err:#}"
        )));
        return OsdFilesSource::Unavailable;
    }

    // 读取保险箱状态以核验无跨版本冲突、无待收敛事务且缺失项未永久清空。
    let state_path = vault.join(PRUNE_STATE_FILE_NAME);
    let vault_state: Option<VaultPruneStateView> = match fs::read_to_string(&state_path) {
        Ok(raw) => match serde_json::from_str(&raw) {
            Ok(st) => Some(st),
            Err(err) => {
                blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                    "解析保险箱状态 {PRUNE_STATE_FILE_NAME} 失败：{err}"
                )));
                return OsdFilesSource::Unavailable;
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            blockers.push(OsdGateBlocker::VaultAccessDenied(
                state_path.display().to_string(),
            ));
            return OsdFilesSource::Unavailable;
        }
        Err(e) => {
            blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                "读取保险箱状态失败：{e}"
            )));
            return OsdFilesSource::Unavailable;
        }
    };

    if let Some(st) = &vault_state {
        if let Some(src_ver) = &st.source_version
            && !src_ver.eq_ignore_ascii_case(SUPPORTED_PCMANAGER_VERSION)
        {
            blockers.push(OsdGateBlocker::CrossVersionStateConflict {
                state_version: src_ver.clone(),
                target_version: SUPPORTED_PCMANAGER_VERSION.to_string(),
            });
            return OsdFilesSource::Unavailable;
        }
        if st.pending_purge.is_some() || !st.pending_ops.is_empty() {
            blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(
                "保险箱存在未收敛的写前日志或待清空事务，请先处理异常状态。".into(),
            ));
            return OsdFilesSource::Unavailable;
        }
    }

    let vault_files = vault.join("files");
    let mut need_vault_restore = false;

    for (idx, (name, exp_size, exp_sha)) in targets.iter().enumerate() {
        let vault_file = vault_files.join(name);
        let vault_meta = fs::symlink_metadata(&vault_file);
        match vault_meta {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                blockers.push(OsdGateBlocker::VaultAccessDenied(
                    vault_file.display().to_string(),
                ));
                return OsdFilesSource::Unavailable;
            }
            Ok(_) => {
                // 无论现用是否存在，保险箱中该文件都必须通过完整正版哈希与签名核验（防止双边冲突）。
                if let Err(err) =
                    verify_exact_binary(env, &vault_file, *exp_size, exp_sha, V60247_OSD_PUBLISHER)
                {
                    blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                        "保险箱副本 {name} 校验未通过：{err:#}"
                    )));
                    return OsdFilesSource::Unavailable;
                }
                if !live_present[idx] {
                    let Some(st) = &vault_state else {
                        blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                            "保险箱存在 {name} 但缺少 {PRUNE_STATE_FILE_NAME}，拒绝未登记恢复"
                        )));
                        return OsdFilesSource::Unavailable;
                    };
                    if st.source_version.as_deref() != Some(SUPPORTED_PCMANAGER_VERSION) {
                        blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(
                            "保险箱缺少明确 6.0.2.47 来源标记 source_version，拒绝恢复".into(),
                        ));
                        return OsdFilesSource::Unavailable;
                    }
                    if path_in_list(&st.purged_version_paths, name) {
                        blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                            "{name} 曾被记录为已永久清理，存在残留冲突"
                        )));
                        return OsdFilesSource::Unavailable;
                    }
                    if !path_in_list(&st.vaulted_version_paths, name) {
                        blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                            "保险箱中 {name} 未在 vaulted_version_paths 登记，拒绝自动恢复"
                        )));
                        return OsdFilesSource::Unavailable;
                    }
                    need_vault_restore = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !live_present[idx] {
                    let purged = vault_state
                        .as_ref()
                        .is_some_and(|st| path_in_list(&st.purged_version_paths, name));
                    let msg = if purged {
                        format!(
                            "{name} 的保险箱备份已被永久清空，无法本地恢复，需通过官方安装包修复"
                        )
                    } else {
                        format!("版本目录与保险箱均缺少 {name}，无法本地恢复，需通过官方安装包修复")
                    };
                    blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(msg));
                    return OsdFilesSource::Unavailable;
                }
            }
            Err(e) => {
                blockers.push(OsdGateBlocker::OsdBinariesUnavailableOrTampered(format!(
                    "读取保险箱 {name} 元数据失败：{e}"
                )));
                return OsdFilesSource::Unavailable;
            }
        }
    }

    if need_vault_restore {
        OsdFilesSource::VaultRestorable
    } else {
        OsdFilesSource::LiveDir
    }
}

fn path_in_list(list: &[String], target: &str) -> bool {
    let norm_target = target.replace('/', "\\");
    list.iter()
        .any(|item| item.replace('/', "\\").eq_ignore_ascii_case(&norm_target))
}

fn resolve_vault_root_readonly(version_dir: &Path) -> PathBuf {
    let base = version_dir.parent().unwrap_or(version_dir);
    if let Some(ver) = version_dir.file_name().and_then(|s| s.to_str())
        && ver == SUPPORTED_PCMANAGER_VERSION
    {
        let isolated = base.join(format!("{VAULT_DIR_NAME}_{ver}"));
        if !matches!(fs::symlink_metadata(&isolated), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return isolated;
        }
    }
    let shared = base.join(VAULT_DIR_NAME);
    if matches!(fs::symlink_metadata(&shared), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        let legacy = base.join(LEGACY_VAULT_DIR_NAME);
        if !matches!(fs::symlink_metadata(&legacy), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return legacy;
        }
    }
    shared
}

fn verify_exact_binary<E: OsdQuietEnv>(
    env: &E,
    path: &Path,
    expected_size: u64,
    expected_sha256: &str,
    expected_publisher: &str,
) -> Result<()> {
    env.check_no_reparse_point(path)?;
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("读取文件元数据失败: {}", path.display()))?;
    if !meta.is_file() {
        bail!("目标不是常规文件: {}", path.display());
    }
    if meta.len() != expected_size {
        bail!(
            "文件大小不符（预期 {expected_size} 字节，实测 {} 字节）: {}",
            meta.len(),
            path.display()
        );
    }
    let sha = sha256_file_streaming(path, expected_size)?;
    if !sha.eq_ignore_ascii_case(expected_sha256) {
        bail!(
            "SHA-256 摘要不符（预期 {expected_sha256}，实测 {sha}）: {}",
            path.display()
        );
    }
    env.verify_authenticode_publisher(path, expected_publisher)?;
    Ok(())
}

fn sha256_file_streaming(path: &Path, expected_len: u64) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("打开文件失败: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("读取文件失败: {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.checked_add(n as u64).context("文件大小溢出")?;
    }
    if total != expected_len {
        bail!("读取期间文件长度发生变化: {}", path.display());
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub fn parse_service_exe_path(raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("ImagePath 为空");
    }
    let extracted = if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"').context("ImagePath 引号未闭合")?;
        &rest[..end]
    } else {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pos) = lower.find(".exe") {
            let end = pos + 4;
            let tail = &trimmed[end..];
            if tail.is_empty() || tail.starts_with(char::is_whitespace) {
                &trimmed[..end]
            } else {
                bail!("ImagePath 格式异常: {trimmed}");
            }
        } else {
            bail!("ImagePath 未包含 .exe 路径: {trimmed}");
        }
    };
    if extracted.contains('%') || extracted.contains('\0') {
        bail!("ImagePath 包含未展开环境变量或非法字符: {extracted}");
    }
    let path = PathBuf::from(extracted);
    if !path.is_absolute() {
        bail!("ImagePath 必须为绝对路径: {extracted}");
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("ImagePath 禁止包含目录穿越片段: {extracted}");
    }
    Ok(path)
}

fn normalize_path_for_compare(p: &Path) -> String {
    let resolved = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = resolved.to_string_lossy().replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn same_dir_path(a: &Path, b: &Path) -> bool {
    normalize_path_for_compare(a) == normalize_path_for_compare(b)
}

fn observe_midevice_log_tail(log_path: &Path) -> OsdLogObservation {
    let Ok(meta) = fs::symlink_metadata(log_path) else {
        return OsdLogObservation::Unavailable;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return OsdLogObservation::Unavailable;
    }
    let Ok(mut f) = File::open(log_path) else {
        return OsdLogObservation::Unavailable;
    };
    let len = meta.len();
    let start = len.saturating_sub(LOG_TAIL_MAX_BYTES);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return OsdLogObservation::Unavailable;
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return OsdLogObservation::Unavailable;
    }
    let text = String::from_utf8_lossy(&buf);
    let mut last_wait_idx = None;
    let mut last_not_running_idx = None;
    let mut recent_warnings = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if line.contains("MonitorOSDUtility wait INFINITE") {
            last_wait_idx = Some(idx);
        } else if line.contains("OSD is not running!") {
            last_not_running_idx = Some(idx);
            recent_warnings += 1;
        }
    }
    match (last_wait_idx, last_not_running_idx) {
        (Some(w), Some(n)) if w > n => OsdLogObservation::WaitInfinite,
        (Some(_), None) => OsdLogObservation::WaitInfinite,
        (_, Some(_)) => OsdLogObservation::PollingNotRunning { recent_warnings },
        (None, None) => OsdLogObservation::Unavailable,
    }
}

/// 真实 Windows 运行环境实现（仅由生产代码调用，绝不在单元测试中写入真实系统）。
pub struct RealOsdQuietEnv;

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
    };
    use windows_sys::Win32::Security::WinTrust::*;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, GetFileVersionInfoSizeW, GetFileVersionInfoW,
        VS_FIXEDFILEINFO, VerQueryValueW,
    };
    use winreg::enums::*;
    use winreg::{RegKey, RegValue};

    const SERVICES_BASE: &str = r"SYSTEM\CurrentControlSet\Services";
    const TIMI_CLIENTS_BASE: &str = r"SOFTWARE\Timi Personal Computing\Update\Clients";
    const IFEO_BASE: &str =
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut core::ffi::c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn WTSGetActiveConsoleSessionId() -> u32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut core::ffi::c_void,
            desired_access: u32,
            token_handle: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut core::ffi::c_void,
            token_information_class: u32,
            token_information: *mut core::ffi::c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *const core::ffi::c_void, string_sid: *mut *mut u16) -> i32;
        fn LookupAccountNameW(
            lp_system_name: *const u16,
            lp_account_name: *const u16,
            sid: *mut core::ffi::c_void,
            cb_sid: *mut u32,
            referenced_domain_name: *mut u16,
            cch_referenced_domain_name: *mut u32,
            pe_use: *mut u32,
        ) -> i32;
    }

    #[link(name = "wtsapi32")]
    unsafe extern "system" {
        fn WTSQuerySessionInformationW(
            h_server: *mut core::ffi::c_void,
            session_id: u32,
            wts_info_class: u32,
            pp_buffer: *mut *mut u16,
            p_bytes_returned: *mut u32,
        ) -> i32;
        fn WTSFreeMemory(p_memory: *mut core::ffi::c_void);
    }

    fn sid_to_string(sid: *const core::ffi::c_void) -> Result<String> {
        if sid.is_null() {
            bail!("SID 指针为空");
        }
        let mut ptr_str: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut ptr_str) };
        if ok == 0 || ptr_str.is_null() {
            bail!("ConvertSidToStringSidW 失败");
        }
        let mut len = 0usize;
        unsafe {
            while *ptr_str.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr_str, len));
            LocalFree(ptr_str.cast());
            Ok(s)
        }
    }

    fn current_process_sid() -> Result<String> {
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_USER_CLASS: u32 = 1;
        let mut token: *mut core::ffi::c_void = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            bail!("OpenProcessToken 失败");
        }
        let res = (|| -> Result<String> {
            let mut needed = 0u32;
            unsafe {
                GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
            }
            if needed == 0 || needed > 64 * 1024 {
                bail!("GetTokenInformation 获取缓冲区大小失败");
            }
            let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TOKEN_USER_CLASS,
                    buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            };
            if ok == 0 {
                bail!("GetTokenInformation(TokenUser) 失败");
            }
            let tu = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
            sid_to_string(tu.user.sid)
        })();
        unsafe {
            CloseHandle(token);
        }
        res
    }

    fn query_wts_string(session_id: u32, class_id: u32) -> Result<String> {
        let mut buf: *mut u16 = ptr::null_mut();
        let mut bytes = 0u32;
        let ok = unsafe {
            WTSQuerySessionInformationW(ptr::null_mut(), session_id, class_id, &mut buf, &mut bytes)
        };
        if ok == 0 {
            bail!("WTSQuerySessionInformationW(class={class_id}) 失败");
        }
        let s = if buf.is_null() || bytes < 2 {
            String::new()
        } else {
            let slice = unsafe { std::slice::from_raw_parts(buf, (bytes as usize) / 2) };
            let trimmed = slice
                .iter()
                .position(|&c| c == 0)
                .map(|i| &slice[..i])
                .unwrap_or(slice);
            String::from_utf16_lossy(trimmed)
        };
        if !buf.is_null() {
            unsafe {
                WTSFreeMemory(buf.cast());
            }
        }
        Ok(s)
    }

    fn lookup_account_sid(account: &str) -> Result<String> {
        let acc_w = wide(OsStr::new(account));
        let mut cb_sid = 0u32;
        let mut cch_dom = 0u32;
        let mut use_kind = 0u32;
        unsafe {
            LookupAccountNameW(
                ptr::null(),
                acc_w.as_ptr(),
                ptr::null_mut(),
                &mut cb_sid,
                ptr::null_mut(),
                &mut cch_dom,
                &mut use_kind,
            );
        }
        if cb_sid == 0 || cb_sid > 4096 {
            bail!("LookupAccountNameW 无法解析账号 SID: {account}");
        }
        let mut sid_buf = vec![0u64; (cb_sid as usize).div_ceil(8)];
        let mut dom_buf = vec![0u16; (cch_dom as usize).max(1)];
        let ok = unsafe {
            LookupAccountNameW(
                ptr::null(),
                acc_w.as_ptr(),
                sid_buf.as_mut_ptr().cast(),
                &mut cb_sid,
                dom_buf.as_mut_ptr(),
                &mut cch_dom,
                &mut use_kind,
            )
        };
        if ok == 0 {
            bail!("LookupAccountNameW 查询失败: {account}");
        }
        sid_to_string(sid_buf.as_ptr().cast())
    }

    fn read_dword_raw(key: &RegKey, name: &str) -> Result<RegDwordRead> {
        match key.get_raw_value(name) {
            Ok(RegValue {
                vtype: REG_DWORD,
                bytes,
            }) if bytes.len() == 4 => Ok(RegDwordRead::Dword(u32::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ]))),
            Ok(_) => Ok(RegDwordRead::WrongKind),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RegDwordRead::Missing),
            Err(e) => {
                Err(e).with_context(|| format!("读取 HKCU\\{OSD_SWITCH_REG_SUBKEY}\\{name} 失败"))
            }
        }
    }

    impl OsdQuietEnv for RealOsdQuietEnv {
        fn is_windows(&self) -> bool {
            true
        }

        fn query_service_image_path(&self, service_name: &str) -> Result<Option<String>> {
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            let key = match hklm
                .open_subkey_with_flags(format!(r"{SERVICES_BASE}\{service_name}"), KEY_READ)
            {
                Ok(k) => k,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e).context("打开服务注册表键失败"),
            };
            match key.get_value::<String, _>("ImagePath") {
                Ok(s) => Ok(Some(s)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).context("读取服务 ImagePath 失败"),
            }
        }

        fn query_file_version(&self, path: &Path) -> Result<String> {
            let wpath = wide(path.as_os_str());
            let mut data = ptr::null_mut();
            let mut len = 0u32;
            let info = unsafe {
                let n = GetFileVersionInfoSizeW(wpath.as_ptr(), ptr::null_mut());
                if n == 0 || n > 4 * 1024 * 1024 {
                    bail!("找不到有效文件版本资源：{}", path.display());
                }
                let mut buf = vec![0u8; n as usize];
                if GetFileVersionInfoW(wpath.as_ptr(), 0, n, buf.as_mut_ptr().cast()) == 0
                    || VerQueryValueW(
                        buf.as_ptr().cast(),
                        windows_sys::core::w!("\\"),
                        &mut data,
                        &mut len,
                    ) == 0
                    || data.is_null()
                    || (len as usize) < size_of::<VS_FIXEDFILEINFO>()
                {
                    bail!("读取文件版本资源失败：{}", path.display());
                }
                data.cast::<VS_FIXEDFILEINFO>().read_unaligned()
            };
            if info.dwSignature != 0xfeef_04bd {
                bail!("文件版本资源签名异常");
            }
            let (ms, ls) = (info.dwFileVersionMS, info.dwFileVersionLS);
            Ok(format!(
                "{}.{}.{}.{}",
                ms >> 16,
                ms & 0xffff,
                ls >> 16,
                ls & 0xffff
            ))
        }

        fn verify_authenticode_publisher(
            &self,
            path: &Path,
            expected_publisher: &str,
        ) -> Result<()> {
            let wpath = wide(path.as_os_str());
            let mut info = WINTRUST_FILE_INFO {
                cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
                pcwszFilePath: wpath.as_ptr(),
                ..Default::default()
            };
            let mut data = WINTRUST_DATA {
                cbStruct: size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwUnionChoice: WTD_CHOICE_FILE,
                Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
                ..Default::default()
            };
            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let mut display = [0u16; 256];
            let (status, n) = unsafe {
                let status = WinVerifyTrustEx(ptr::null_mut(), &mut action, &mut data);
                let mut n = 0u32;
                if status == 0 && !data.hWVTStateData.is_null() {
                    let chain = WTHelperProvDataFromStateData(data.hWVTStateData);
                    if !chain.is_null() {
                        let signer = WTHelperGetProvSignerFromChain(chain, 0, 0, 0);
                        if !signer.is_null() {
                            let cert = WTHelperGetProvCertFromChain(signer, 0);
                            if !cert.is_null() && !(*cert).pCert.is_null() {
                                n = CertGetNameStringW(
                                    (*cert).pCert,
                                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                    0,
                                    ptr::null(),
                                    display.as_mut_ptr(),
                                    display.len() as u32,
                                );
                            }
                        }
                    }
                }
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrustEx(ptr::null_mut(), &mut action, &mut data);
                (status, n as usize)
            };
            if status != 0 || n == 0 || n > display.len() {
                bail!(
                    "离线 Authenticode 验签失败（status=0x{status:08x}）：{}",
                    path.display()
                );
            }
            let actual = String::from_utf16_lossy(&display[..n - 1]);
            if actual != expected_publisher {
                bail!(
                    "数字签名发布者不符（预期 {expected_publisher}，实测 {actual}）：{}",
                    path.display()
                );
            }
            Ok(())
        }

        fn query_pcmanager_install_path(&self, app_id: u32) -> Result<Option<PathBuf>> {
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            let root =
                match hklm.open_subkey_with_flags(TIMI_CLIENTS_BASE, KEY_READ | KEY_WOW64_64KEY) {
                    Ok(k) => k,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e).context("打开 Timi Update\\Clients 键失败"),
                };
            for sub_name in root.enum_keys().flatten() {
                let Ok(sub) = root.open_subkey_with_flags(&sub_name, KEY_READ | KEY_WOW64_64KEY)
                else {
                    continue;
                };
                let matched = match sub.get_value::<String, _>("AppId") {
                    Ok(s) => s.trim().parse::<u32>().ok() == Some(app_id),
                    Err(_) => sub.get_value::<u32, _>("AppId").ok() == Some(app_id),
                };
                if matched && let Ok(install) = sub.get_value::<String, _>("InstallPath") {
                    let trimmed = install.trim();
                    if !trimmed.is_empty() {
                        return Ok(Some(PathBuf::from(trimmed)));
                    }
                }
            }
            Ok(None)
        }

        fn query_ifeo_debugger(&self, exe: &str) -> Result<Option<String>> {
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            let path = format!(r"{IFEO_BASE}\{exe}");
            for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                match hklm.open_subkey_with_flags(&path, KEY_READ | view) {
                    Ok(key) => match key.get_value::<String, _>("Debugger") {
                        Ok(val) if !val.trim().is_empty() => return Ok(Some(val)),
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(e)
                                .with_context(|| format!("读取 {exe} IFEO Debugger 失败"));
                        }
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e).with_context(|| format!("打开 {exe} IFEO 键失败")),
                }
            }
            Ok(None)
        }

        fn query_session_identity(&self) -> Result<SessionIdentity> {
            const WTS_USER_NAME: u32 = 5;
            const WTS_DOMAIN_NAME: u32 = 7;

            let process_user_sid = current_process_sid()?;
            let session_id = unsafe { WTSGetActiveConsoleSessionId() };
            if session_id == u32::MAX {
                return Ok(SessionIdentity {
                    process_user_sid,
                    console_user_sid: None,
                    console_user_display: "<无活动控制台会话>".into(),
                });
            }
            let user = query_wts_string(session_id, WTS_USER_NAME)?;
            let domain = query_wts_string(session_id, WTS_DOMAIN_NAME).unwrap_or_default();
            if user.trim().is_empty() {
                return Ok(SessionIdentity {
                    process_user_sid,
                    console_user_sid: None,
                    console_user_display: format!("<会话 {session_id} 未登录交互用户>"),
                });
            }
            let qualified = if domain.trim().is_empty() {
                user.clone()
            } else {
                format!(r"{domain}\{user}")
            };
            let console_user_sid = lookup_account_sid(&qualified)
                .or_else(|_| lookup_account_sid(&user))
                .ok();
            Ok(SessionIdentity {
                process_user_sid,
                console_user_sid,
                console_user_display: qualified,
            })
        }

        fn read_hkcu_osd_switches(&self) -> Result<(bool, [RegDwordRead; 3])> {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let key = match hkcu.open_subkey_with_flags(OSD_SWITCH_REG_SUBKEY, KEY_READ) {
                Ok(k) => k,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok((false, [RegDwordRead::Missing; 3]));
                }
                Err(e) => return Err(e).context("打开 HKCU\\Software\\MI\\OSD\\Switch 失败"),
            };
            Ok((
                true,
                [
                    read_dword_raw(&key, OSD_SWITCH_VALUE_MAIN)?,
                    read_dword_raw(&key, OSD_SWITCH_VALUE_CAPSLOCK)?,
                    read_dword_raw(&key, OSD_SWITCH_VALUE_NUMLOCK)?,
                ],
            ))
        }

        fn write_hkcu_osd_switches(&self, values: [u32; 3]) -> Result<()> {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let (key, _) = hkcu
                .create_subkey_with_flags(OSD_SWITCH_REG_SUBKEY, KEY_SET_VALUE | KEY_QUERY_VALUE)
                .context("创建或打开 HKCU\\Software\\MI\\OSD\\Switch 失败")?;
            for (name, val) in OSD_SWITCH_VALUE_NAMES.iter().zip(values.iter()) {
                key.set_value(name, val).with_context(|| {
                    format!("写入 HKCU\\{OSD_SWITCH_REG_SUBKEY}\\{name}={val} 失败")
                })?;
            }
            Ok(())
        }

        fn restore_hkcu_osd_switches(
            &self,
            key_existed_before: bool,
            values: [Option<u32>; 3],
        ) -> Result<()> {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let need_key = key_existed_before || values.iter().any(Option::is_some);
            if need_key {
                let (key, _) = hkcu
                    .create_subkey_with_flags(
                        OSD_SWITCH_REG_SUBKEY,
                        KEY_SET_VALUE | KEY_QUERY_VALUE,
                    )
                    .context("打开 HKCU\\Software\\MI\\OSD\\Switch 失败")?;
                for (name, val_opt) in OSD_SWITCH_VALUE_NAMES.iter().zip(values.iter()) {
                    match val_opt {
                        Some(v) => {
                            key.set_value(name, v).with_context(|| {
                                format!("还原 HKCU\\{OSD_SWITCH_REG_SUBKEY}\\{name}={v} 失败")
                            })?;
                        }
                        None => match key.delete_value(name) {
                            Ok(()) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                return Err(e).with_context(|| {
                                    format!("删除 HKCU\\{OSD_SWITCH_REG_SUBKEY}\\{name} 失败")
                                });
                            }
                        },
                    }
                }
            } else {
                match hkcu.open_subkey_with_flags(OSD_SWITCH_REG_SUBKEY, KEY_READ | KEY_SET_VALUE) {
                    Ok(key) => {
                        for name in OSD_SWITCH_VALUE_NAMES {
                            match key.delete_value(name) {
                                Ok(()) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                Err(e) => {
                                    return Err(e).with_context(|| {
                                        format!("删除 HKCU\\{OSD_SWITCH_REG_SUBKEY}\\{name} 失败")
                                    });
                                }
                            }
                        }
                        let has_values = key.enum_values().next().is_some();
                        let has_subkeys = key.enum_keys().next().is_some();
                        drop(key);
                        if !has_values && !has_subkeys {
                            let _ = hkcu.delete_subkey(OSD_SWITCH_REG_SUBKEY);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(e)
                            .context("打开 HKCU\\Software\\MI\\OSD\\Switch 清理新建开关失败");
                    }
                }
            }
            Ok(())
        }

        fn check_no_reparse_point(&self, path: &Path) -> Result<()> {
            use std::os::windows::fs::MetadataExt;
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        bail!("安全护栏拦截：拒绝符号链接 {}", path.display());
                    }
                    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        bail!("安全护栏拦截：检测到 NTFS 重解析点 {}", path.display());
                    }
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("读取路径元数据失败: {}", path.display())),
            }
        }
    }
}

#[cfg(not(windows))]
impl OsdQuietEnv for RealOsdQuietEnv {
    fn is_windows(&self) -> bool {
        false
    }
    fn query_service_image_path(&self, _service_name: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn query_file_version(&self, _path: &Path) -> Result<String> {
        bail!("非 Windows 平台不支持")
    }
    fn verify_authenticode_publisher(&self, _path: &Path, _expected_publisher: &str) -> Result<()> {
        bail!("非 Windows 平台不支持")
    }
    fn query_pcmanager_install_path(&self, _app_id: u32) -> Result<Option<PathBuf>> {
        Ok(None)
    }
    fn query_ifeo_debugger(&self, _exe: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn query_session_identity(&self) -> Result<SessionIdentity> {
        bail!("非 Windows 平台不支持")
    }
    fn read_hkcu_osd_switches(&self) -> Result<(bool, [RegDwordRead; 3])> {
        bail!("非 Windows 平台不支持")
    }
    fn write_hkcu_osd_switches(&self, _values: [u32; 3]) -> Result<()> {
        bail!("非 Windows 平台不支持")
    }
    fn restore_hkcu_osd_switches(
        &self,
        _key_existed_before: bool,
        _values: [Option<u32>; 3],
    ) -> Result<()> {
        bail!("非 Windows 平台不支持")
    }
    fn check_no_reparse_point(&self, path: &Path) -> Result<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("安全护栏拦截：拒绝符号链接 {}", path.display())
            }
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempFixture {
        root: PathBuf,
    }

    impl TempFixture {
        fn new(tag: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "bettermipc_osd_quiet_{tag}_{}_{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }
    }

    impl Drop for TempFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[derive(Clone)]
    struct MockRegistryState {
        key_exists: bool,
        values: [RegDwordRead; 3],
        extra_values: bool,
    }

    #[derive(Clone, Copy, Default)]
    struct MockFaults {
        /// 写入第 `partial_count` 项（0..=3）后模拟中途写入失败。
        fail_write_after: Option<usize>,
        /// 第 N 次读（1-based，针对下一次读取）或紧随写入后的首次读回返回 I/O 错误。
        fail_next_read_after_write: bool,
        /// 写入后篡改读回值以模拟并发改写或写入未生效。
        corrupt_after_write: Option<[RegDwordRead; 3]>,
        /// 还原中途失败（先部分修改后报错）。
        fail_restore_once: bool,
    }

    struct MockEnv {
        is_windows: bool,
        service_image: Option<String>,
        file_versions: BTreeMap<String, String>,
        valid_publishers: BTreeMap<String, String>,
        install_path: Option<PathBuf>,
        ifeo: BTreeMap<String, String>,
        session: SessionIdentity,
        reg: RefCell<MockRegistryState>,
        faults: RefCell<MockFaults>,
        just_wrote: RefCell<bool>,
        log_path: PathBuf,
        reparse_paths: Vec<PathBuf>,
        writes_count: RefCell<usize>,
        midevice_exe_fp: (u64, String),
        midevice_entry_fp: (u64, String),
        osd_launcher_fp: (u64, String),
        osd_utility_fp: (u64, String),
    }

    impl MockEnv {
        fn key(path: &Path) -> String {
            normalize_path_for_compare(path)
        }

        fn write_synthetic_binary(path: &Path, payload: &[u8]) -> (u64, String) {
            fs::write(path, payload).unwrap();
            let len = payload.len() as u64;
            let sha = sha256_file_streaming(path, len).unwrap();
            (len, sha)
        }

        fn build_valid(root: &Path) -> (Self, PathBuf, PathBuf) {
            // 完全自包含的临时离线夹具，不依赖任何本机路径或用户名，并仍执行真实流式 SHA-256 校验。
            let svc_dir = root
                .join("MiService")
                .join(SUPPORTED_MIDEVICE_VERSION)
                .join("MiDeviceService");
            fs::create_dir_all(&svc_dir).unwrap();
            let svc_exe = svc_dir.join(MIDEVICE_SERVICE_EXE);
            let entry_dll = svc_dir.join(MIDEVICE_ENTRY_DLL);
            let midevice_exe_fp =
                Self::write_synthetic_binary(&svc_exe, b"MOCK_MIDEVICE_SERVICE_EXE_4_1_1_870_BIN");
            let midevice_entry_fp = Self::write_synthetic_binary(
                &entry_dll,
                b"MOCK_MIDEVICE_SERVICE_ENTRY_DLL_4_1_1_870_BIN",
            );

            let ver_dir = root
                .join("XiaomiPCManager")
                .join(SUPPORTED_PCMANAGER_VERSION);
            fs::create_dir_all(&ver_dir).unwrap();
            let live_launcher = ver_dir.join(OSD_LAUNCHER_EXE);
            let live_utility = ver_dir.join(OSD_UTILITY_EXE);
            let osd_launcher_fp =
                Self::write_synthetic_binary(&live_launcher, b"MOCK_OSD_LAUNCHER_6_0_2_47_BIN");
            let osd_utility_fp = Self::write_synthetic_binary(&live_utility, &vec![0x5Au8; 256]);

            let log_path = root.join("MiDeviceService_log.txt");
            fs::write(
                &log_path,
                "2026-12-30 00:43:00,505 WARNING 13404 osd_monitor.cpp 374: OSD is not running! retry_times: 0\n",
            )
            .unwrap();

            let mut file_versions = BTreeMap::new();
            file_versions.insert(Self::key(&svc_exe), SUPPORTED_MIDEVICE_VERSION.into());

            let mut valid_publishers = BTreeMap::new();
            valid_publishers.insert(Self::key(&svc_exe), V411870_MIDEVICE_PUBLISHER.into());
            valid_publishers.insert(Self::key(&entry_dll), V411870_MIDEVICE_PUBLISHER.into());
            valid_publishers.insert(Self::key(&live_launcher), V60247_OSD_PUBLISHER.into());
            valid_publishers.insert(Self::key(&live_utility), V60247_OSD_PUBLISHER.into());

            let env = MockEnv {
                is_windows: true,
                service_image: Some(format!("\"{}\"", svc_exe.display())),
                file_versions,
                valid_publishers,
                install_path: Some(ver_dir.clone()),
                ifeo: BTreeMap::new(),
                session: SessionIdentity {
                    process_user_sid: "S-1-5-21-1000-2000-3000-1001".into(),
                    console_user_sid: Some("S-1-5-21-1000-2000-3000-1001".into()),
                    console_user_display: r"PC\UserA".into(),
                },
                reg: RefCell::new(MockRegistryState {
                    key_exists: true,
                    values: [
                        RegDwordRead::Dword(1),
                        RegDwordRead::Dword(0),
                        RegDwordRead::Dword(1),
                    ],
                    extra_values: false,
                }),
                faults: RefCell::new(MockFaults::default()),
                just_wrote: RefCell::new(false),
                log_path,
                reparse_paths: Vec::new(),
                writes_count: RefCell::new(0),
                midevice_exe_fp,
                midevice_entry_fp,
                osd_launcher_fp,
                osd_utility_fp,
            };
            (env, ver_dir, svc_exe)
        }

        fn move_live_osd_to_vault(&mut self, ver_dir: &Path, register_state: bool) -> PathBuf {
            let vault = ver_dir.parent().unwrap().join(VAULT_DIR_NAME);
            let vf = vault.join("files");
            fs::create_dir_all(&vf).unwrap();
            for name in [OSD_LAUNCHER_EXE, OSD_UTILITY_EXE] {
                let src = ver_dir.join(name);
                let dst = vf.join(name);
                fs::rename(&src, &dst).unwrap();
                self.valid_publishers
                    .insert(Self::key(&dst), V60247_OSD_PUBLISHER.into());
            }
            if register_state {
                let state = serde_json::json!({
                    "source_version": SUPPORTED_PCMANAGER_VERSION,
                    "vaulted_version_paths": [OSD_LAUNCHER_EXE, OSD_UTILITY_EXE],
                    "purged_version_paths": [],
                    "pending_ops": [],
                    "pending_purge": null
                });
                fs::write(
                    vault.join(PRUNE_STATE_FILE_NAME),
                    serde_json::to_vec_pretty(&state).unwrap(),
                )
                .unwrap();
            }
            vault
        }
    }

    impl OsdQuietEnv for MockEnv {
        fn is_windows(&self) -> bool {
            self.is_windows
        }

        fn query_service_image_path(&self, service_name: &str) -> Result<Option<String>> {
            assert_eq!(service_name, SUPPORTED_MIDEVICE_SERVICE_NAME);
            Ok(self.service_image.clone())
        }

        fn query_file_version(&self, path: &Path) -> Result<String> {
            self.file_versions
                .get(&Self::key(path))
                .cloned()
                .context("mock missing file version")
        }

        fn verify_authenticode_publisher(
            &self,
            path: &Path,
            expected_publisher: &str,
        ) -> Result<()> {
            let actual = self
                .valid_publishers
                .get(&Self::key(path))
                .context("mock unsigned binary")?;
            if actual != expected_publisher {
                bail!("mock publisher mismatch: {actual} != {expected_publisher}");
            }
            Ok(())
        }

        fn query_pcmanager_install_path(&self, app_id: u32) -> Result<Option<PathBuf>> {
            assert_eq!(app_id, SUPPORTED_PCMANAGER_APP_ID);
            Ok(self.install_path.clone())
        }

        fn query_ifeo_debugger(&self, exe: &str) -> Result<Option<String>> {
            Ok(self
                .ifeo
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(exe))
                .map(|(_, v)| v.clone()))
        }

        fn query_session_identity(&self) -> Result<SessionIdentity> {
            Ok(self.session.clone())
        }

        fn read_hkcu_osd_switches(&self) -> Result<(bool, [RegDwordRead; 3])> {
            if *self.just_wrote.borrow() {
                *self.just_wrote.borrow_mut() = false;
                let mut f = self.faults.borrow_mut();
                if f.fail_next_read_after_write {
                    f.fail_next_read_after_write = false;
                    bail!("mock simulated post-write readback I/O error");
                }
                if let Some(corrupted) = f.corrupt_after_write.take() {
                    return Ok((true, corrupted));
                }
            }
            let r = self.reg.borrow();
            Ok((r.key_exists, r.values))
        }

        fn write_hkcu_osd_switches(&self, values: [u32; 3]) -> Result<()> {
            *self.writes_count.borrow_mut() += 1;
            let mut r = self.reg.borrow_mut();
            r.key_exists = true;
            if let Some(partial) = self.faults.borrow_mut().fail_write_after.take() {
                for (slot, &val) in r.values.iter_mut().zip(values.iter()).take(partial) {
                    *slot = RegDwordRead::Dword(val);
                }
                bail!("mock simulated mid-write failure after {partial} value(s)");
            }
            r.values = [
                RegDwordRead::Dword(values[0]),
                RegDwordRead::Dword(values[1]),
                RegDwordRead::Dword(values[2]),
            ];
            *self.just_wrote.borrow_mut() = true;
            Ok(())
        }

        fn restore_hkcu_osd_switches(
            &self,
            key_existed_before: bool,
            values: [Option<u32>; 3],
        ) -> Result<()> {
            *self.writes_count.borrow_mut() += 1;
            let mut r = self.reg.borrow_mut();
            if self.faults.borrow_mut().fail_restore_once {
                self.faults.borrow_mut().fail_restore_once = false;
                // 模拟还原首项后中断
                r.key_exists = true;
                r.values[0] = match values[0] {
                    Some(v) => RegDwordRead::Dword(v),
                    None => RegDwordRead::Missing,
                };
                bail!("mock simulated mid-restore failure");
            }
            let any_some = values.iter().any(Option::is_some);
            if key_existed_before || any_some {
                r.key_exists = true;
                for i in 0..3 {
                    r.values[i] = match values[i] {
                        Some(v) => RegDwordRead::Dword(v),
                        None => RegDwordRead::Missing,
                    };
                }
            } else {
                r.values = [RegDwordRead::Missing; 3];
                if !r.extra_values {
                    r.key_exists = false;
                }
            }
            *self.just_wrote.borrow_mut() = true;
            Ok(())
        }

        fn check_no_reparse_point(&self, path: &Path) -> Result<()> {
            let key = Self::key(path);
            if self.reparse_paths.iter().any(|p| Self::key(p) == key) {
                bail!("mock reparse point detected: {}", path.display());
            }
            Ok(())
        }

        fn midevice_log_path(&self) -> PathBuf {
            self.log_path.clone()
        }

        fn expected_midevice_exe_fingerprint(&self) -> (u64, String) {
            self.midevice_exe_fp.clone()
        }

        fn expected_midevice_entry_fingerprint(&self) -> (u64, String) {
            self.midevice_entry_fp.clone()
        }

        fn expected_osd_launcher_fingerprint(&self) -> (u64, String) {
            self.osd_launcher_fp.clone()
        }

        fn expected_osd_utility_fingerprint(&self) -> (u64, String) {
            self.osd_utility_fp.clone()
        }
    }

    #[test]
    fn apply_idempotent_reapply_and_lossless_revert_from_existing_values() {
        let fx = TempFixture::new("roundtrip_existing");
        let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);

        let support = probe_support_with(&env, &ver_dir, false, None);
        assert!(support.supported, "{:?}", support.blockers);
        assert_eq!(support.osd_files_source, OsdFilesSource::LiveDir);
        assert!(matches!(
            support.log_hint,
            OsdLogObservation::PollingNotRunning { recent_warnings: 1 }
        ));

        // 首次两阶段应用：先零写入 prepare，落盘后再 commit
        let (prepared, prep_support) = prepare_switches_with(&env, &ver_dir, false, None).unwrap();
        assert!(prep_support.supported);
        assert_eq!(
            *env.writes_count.borrow(),
            0,
            "prepare_switches 必须严格零写入"
        );
        assert_eq!(prepared.schema, OSD_QUIET_STATE_SCHEMA);
        assert_eq!(prepared.source_version, SUPPORTED_PCMANAGER_VERSION);
        assert_eq!(prepared.midevice_version, SUPPORTED_MIDEVICE_VERSION);
        assert!(prepared.key_existed_before);
        assert_eq!(prepared.orig_osd_switch, Some(1));
        assert_eq!(prepared.orig_osd_caps_lock, Some(0));
        assert_eq!(prepared.orig_osd_num_lock, Some(1));

        // 模拟调用方在任何 HKCU 写入前将 prepared 持久化到 JSON
        let state_json = serde_json::to_string(&prepared).unwrap();
        let persisted_state: OsdQuietState = serde_json::from_str(&state_json).unwrap();
        let logs = commit_prepared_switches_with(&env, &ver_dir, false, &persisted_state).unwrap();
        assert!(
            !logs
                .iter()
                .any(|line| line.contains(&prepared.owner_user_sid))
        );
        assert!(logs.iter().any(|l| l.contains("仅预期")));
        assert!(
            logs.iter()
                .any(|l| l.contains("取决于原厂程序是否成功常驻"))
        );
        assert!(logs.iter().any(|l| l.contains("复查")));
        assert!(
            !logs
                .iter()
                .any(|l| l.contains("已停止轮询") || l.contains("停止 3 秒刷屏"))
        );
        assert_eq!(
            env.read_hkcu_osd_switches().unwrap(),
            (
                true,
                [
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(0)
                ]
            )
        );

        // 幂等重应用（即使期间被外部改回 OsdSwitch=1）：绝不覆盖原备份快照，仍还原为 0
        env.reg.borrow_mut().values[0] = RegDwordRead::Dword(1);
        let (state2, logs2) =
            apply_switches_with(&env, &ver_dir, false, Some(&persisted_state)).unwrap();
        assert_eq!(state2, persisted_state);
        assert!(logs2.iter().any(|l| l.contains("核实写入结果")));
        assert!(!logs2.iter().any(|l| l.contains(&state2.owner_user_sid)));
        assert_eq!(
            env.read_hkcu_osd_switches().unwrap().1,
            [
                RegDwordRead::Dword(0),
                RegDwordRead::Dword(0),
                RegDwordRead::Dword(0)
            ]
        );

        // 完整无损还原：恢复回原始 (1, 0, 1)
        let rlogs = revert_switches_with(&env, &ver_dir, false, &state2).unwrap();
        assert!(rlogs.iter().any(|l| l.contains("已还原当前用户的原始设置")));
        assert!(!rlogs.iter().any(|l| l.contains(&state2.owner_user_sid)));
        assert_eq!(
            env.read_hkcu_osd_switches().unwrap(),
            (
                true,
                [
                    RegDwordRead::Dword(1),
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(1)
                ]
            )
        );
    }

    #[test]
    fn prepare_then_commit_faults_mid_write_and_readback_recover_losslessly() {
        // 场景 A：写入第 1 项后中途失败 -> 已有预写备份可无损还原至原值 (1, 0, 1)
        {
            let fx = TempFixture::new("fault_mid_write_existing");
            let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let (prepared, _) = prepare_switches_with(&env, &ver_dir, false, None).unwrap();
            assert_eq!(*env.writes_count.borrow(), 0);

            env.faults.borrow_mut().fail_write_after = Some(1);
            let err = commit_prepared_switches_with(&env, &ver_dir, false, &prepared).unwrap_err();
            let err_text = format!("{err:#}");
            assert!(err_text.contains("revert_switches"), "{err_text}");
            // 确认确实发生了中途脏写（OsdSwitch=0，其余仍为原值）
            assert_eq!(
                env.read_hkcu_osd_switches().unwrap().1,
                [
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(1)
                ]
            );

            // 凭借写入前已交给调用方落盘的 prepared 无损还原
            revert_switches_with(&env, &ver_dir, false, &prepared).unwrap();
            assert_eq!(
                env.read_hkcu_osd_switches().unwrap(),
                (
                    true,
                    [
                        RegDwordRead::Dword(1),
                        RegDwordRead::Dword(0),
                        RegDwordRead::Dword(1)
                    ]
                )
            );
        }

        // 场景 B：写入完成但读回复核 I/O 异常 -> 报错且可凭预写备份无损还原
        {
            let fx = TempFixture::new("fault_readback_io");
            let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let (prepared, _) = prepare_switches_with(&env, &ver_dir, false, None).unwrap();
            assert_eq!(*env.writes_count.borrow(), 0);

            env.faults.borrow_mut().fail_next_read_after_write = true;
            let err = commit_prepared_switches_with(&env, &ver_dir, false, &prepared).unwrap_err();
            assert!(format!("{err:#}").contains("读回复核失败"));
            // 此时实际注册表已被改写为 (0,0,0)
            assert_eq!(
                env.read_hkcu_osd_switches().unwrap().1,
                [
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(0)
                ]
            );

            revert_switches_with(&env, &ver_dir, false, &prepared).unwrap();
            assert_eq!(
                env.read_hkcu_osd_switches().unwrap().1,
                [
                    RegDwordRead::Dword(1),
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(1)
                ]
            );
        }

        // 场景 C：写入后读回值不一致 -> 报错且可凭预写备份无损还原
        {
            let fx = TempFixture::new("fault_readback_mismatch");
            let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let (prepared, _) = prepare_switches_with(&env, &ver_dir, false, None).unwrap();

            env.faults.borrow_mut().corrupt_after_write = Some([
                RegDwordRead::Dword(1),
                RegDwordRead::Dword(0),
                RegDwordRead::Dword(0),
            ]);
            let err = commit_prepared_switches_with(&env, &ver_dir, false, &prepared).unwrap_err();
            assert!(format!("{err:#}").contains("读回复核不一致"));

            revert_switches_with(&env, &ver_dir, false, &prepared).unwrap();
            assert_eq!(
                env.read_hkcu_osd_switches().unwrap().1,
                [
                    RegDwordRead::Dword(1),
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(1)
                ]
            );
        }

        // 场景 D：原本不存在 Switch 键，写入中途创建键并写入 1 项后失败 -> 凭预写备份还原并清理新建空键
        {
            let fx = TempFixture::new("fault_mid_write_absent_key");
            let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            {
                let mut r = env.reg.borrow_mut();
                r.key_exists = false;
                r.values = [RegDwordRead::Missing; 3];
            }
            let (prepared, _) = prepare_switches_with(&env, &ver_dir, false, None).unwrap();
            assert!(!prepared.key_existed_before);
            assert_eq!(*env.writes_count.borrow(), 0);

            env.faults.borrow_mut().fail_write_after = Some(1);
            assert!(commit_prepared_switches_with(&env, &ver_dir, false, &prepared).is_err());
            assert_eq!(
                env.read_hkcu_osd_switches().unwrap(),
                (
                    true,
                    [
                        RegDwordRead::Dword(0),
                        RegDwordRead::Missing,
                        RegDwordRead::Missing
                    ]
                )
            );

            revert_switches_with(&env, &ver_dir, false, &prepared).unwrap();
            assert_eq!(
                env.read_hkcu_osd_switches().unwrap(),
                (false, [RegDwordRead::Missing; 3])
            );
        }

        // 场景 E：还原中途失败或还原读回复核不一致时报错保留状态，重试后可完全恢复
        {
            let fx = TempFixture::new("fault_revert_retry");
            let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let (prepared, _) = prepare_switches_with(&env, &ver_dir, false, None).unwrap();
            commit_prepared_switches_with(&env, &ver_dir, false, &prepared).unwrap();

            env.faults.borrow_mut().fail_restore_once = true;
            assert!(revert_switches_with(&env, &ver_dir, false, &prepared).is_err());

            env.faults.borrow_mut().corrupt_after_write = Some([
                RegDwordRead::Dword(0),
                RegDwordRead::Dword(0),
                RegDwordRead::Dword(1),
            ]);
            assert!(revert_switches_with(&env, &ver_dir, false, &prepared).is_err());

            // 最终重试完全恢复
            revert_switches_with(&env, &ver_dir, false, &prepared).unwrap();
            assert_eq!(
                env.read_hkcu_osd_switches().unwrap(),
                (
                    true,
                    [
                        RegDwordRead::Dword(1),
                        RegDwordRead::Dword(0),
                        RegDwordRead::Dword(1)
                    ]
                )
            );
        }
    }

    #[test]
    fn apply_and_revert_when_hkcu_switch_key_did_not_exist_before() {
        let fx = TempFixture::new("roundtrip_missing_key");
        let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
        {
            let mut r = env.reg.borrow_mut();
            r.key_exists = false;
            r.values = [RegDwordRead::Missing; 3];
        }

        let (state, _) = apply_switches_with(&env, &ver_dir, false, None).unwrap();
        assert!(!state.key_existed_before);
        assert_eq!(state.orig_osd_switch, None);
        assert_eq!(state.orig_osd_caps_lock, None);
        assert_eq!(state.orig_osd_num_lock, None);
        assert_eq!(
            env.read_hkcu_osd_switches().unwrap(),
            (
                true,
                [
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(0),
                    RegDwordRead::Dword(0)
                ]
            )
        );

        // 还原后删除由本工具新建的空键
        revert_switches_with(&env, &ver_dir, false, &state).unwrap();
        assert_eq!(
            env.read_hkcu_osd_switches().unwrap(),
            (false, [RegDwordRead::Missing; 3])
        );
    }

    #[test]
    fn vault_restorable_and_bettermipc_ifeo_allowed_without_moving_files() {
        let fx = TempFixture::new("vault_restorable");
        let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
        let vault = env.move_live_osd_to_vault(&ver_dir, true);
        // BetterMiPC 自己的 B1 IFEO (systray.exe) 应放行（后续由后台 svc-osd=0 清理）
        env.ifeo
            .insert(OSD_LAUNCHER_EXE.into(), BETTER_MIPC_IFEO_STUB.into());
        env.ifeo
            .insert(OSD_UTILITY_EXE.into(), BETTER_MIPC_IFEO_STUB.into());

        let support = probe_support_with(&env, &ver_dir, false, None);
        assert!(support.supported, "{:?}", support.blockers);
        assert_eq!(support.osd_files_source, OsdFilesSource::VaultRestorable);

        // apply_switches 只写注册表开关，绝不私自移动保险箱文件！
        let (_state, _) = apply_switches_with(&env, &ver_dir, false, None).unwrap();
        assert!(!ver_dir.join(OSD_LAUNCHER_EXE).exists());
        assert!(!ver_dir.join(OSD_UTILITY_EXE).exists());
        assert!(vault.join("files").join(OSD_LAUNCHER_EXE).is_file());
        assert!(vault.join("files").join(OSD_UTILITY_EXE).is_file());
    }

    #[test]
    fn fail_closed_on_all_gate_violations_with_zero_writes() {
        // 1. files_only 离线模式阻断
        {
            let fx = TempFixture::new("gate_offline");
            let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let s = probe_support_with(&env, &ver_dir, true, None);
            assert!(!s.supported);
            assert!(s.blockers.contains(&OsdGateBlocker::OfflineFilesOnly));
            assert_eq!(s.log_hint, OsdLogObservation::Unavailable);
            assert!(apply_switches_with(&env, &ver_dir, true, None).is_err());
            assert_eq!(*env.writes_count.borrow(), 0);
        }

        // 2. 非 Windows 平台阻断
        {
            let fx = TempFixture::new("gate_non_win");
            let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            env.is_windows = false;
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(s.blockers.contains(&OsdGateBlocker::NonWindowsPlatform));
            assert_eq!(s.log_hint, OsdLogObservation::Unavailable);
        }

        // 3. 非 6.0.2.47 版本阻断
        {
            let fx = TempFixture::new("gate_wrong_pcmanager_ver");
            let (env, _, _) = MockEnv::build_valid(&fx.root);
            let wrong = fx.root.join("XiaomiPCManager").join("6.0.2.30");
            fs::create_dir_all(&wrong).unwrap();
            let s = probe_support_with(&env, &wrong, false, None);
            assert!(!s.supported);
            assert!(s.blockers.iter().any(|b| matches!(
                b,
                OsdGateBlocker::UnsupportedPcManagerVersion(v) if v == "6.0.2.30"
            )));
        }

        // 4. MiDeviceService 版本漂移阻断
        {
            let fx = TempFixture::new("gate_wrong_midevice_ver");
            let (mut env, ver_dir, real_svc) = MockEnv::build_valid(&fx.root);
            env.file_versions
                .insert(MockEnv::key(&real_svc), "4.1.2.900".into());
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(s.blockers.iter().any(|b| matches!(
                b,
                OsdGateBlocker::MiDeviceServiceMissingOrInvalid(m) if m.contains("4.1.2.900")
            )));
        }

        // 5. InstallPath 漂移阻断
        {
            let fx = TempFixture::new("gate_install_path");
            let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            env.install_path = Some(fx.root.join("OtherInstall").join("6.0.2.47"));
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(
                s.blockers
                    .iter()
                    .any(|b| matches!(b, OsdGateBlocker::InstallPathMismatch { .. }))
            );
        }

        // 6. 第三方 IFEO 阻断
        {
            let fx = TempFixture::new("gate_third_party_ifeo");
            let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            env.ifeo
                .insert(OSD_UTILITY_EXE.into(), r"C:\Tools\custom_dbg.exe".into());
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(s.blockers.iter().any(|b| matches!(
                b,
                OsdGateBlocker::ThirdPartyIfeoBlocked { exe, .. } if exe == OSD_UTILITY_EXE
            )));
        }

        // 7. 跨用户提权 SID 不一致阻断（禁止修改他人 HKCU）
        {
            let fx = TempFixture::new("gate_cross_sid");
            let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            env.session.console_user_sid = Some("S-1-5-21-1000-2000-3000-1002".into());
            env.session.console_user_display = r"PC\UserB".into();
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(
                s.blockers
                    .iter()
                    .any(|b| matches!(b, OsdGateBlocker::CrossUserSessionMismatch { .. }))
            );
            assert!(apply_switches_with(&env, &ver_dir, false, None).is_err());
            assert_eq!(*env.writes_count.borrow(), 0);
        }

        // 8. 非 REG_DWORD 注册表值阻断
        {
            let fx = TempFixture::new("gate_wrong_reg_kind");
            let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            env.reg.borrow_mut().values[0] = RegDwordRead::WrongKind;
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(s.blockers.iter().any(|b| matches!(
                b,
                OsdGateBlocker::UnexpectedRegistryValueKind { name } if name == OSD_SWITCH_VALUE_MAIN
            )));
            assert!(apply_switches_with(&env, &ver_dir, false, None).is_err());
            assert_eq!(*env.writes_count.borrow(), 0);
        }

        // 9. OSD 二进制篡改（1 字节变化）或签名失效阻断
        {
            let fx = TempFixture::new("gate_tampered_osd");
            let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let p = ver_dir.join(OSD_UTILITY_EXE);
            let mut bytes = fs::read(&p).unwrap();
            bytes[100] ^= 0xff;
            fs::write(&p, bytes).unwrap();
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(
                s.blockers
                    .iter()
                    .any(|b| matches!(b, OsdGateBlocker::OsdBinariesUnavailableOrTampered(_)))
            );
        }

        // 10. 保险箱已清空（purged）阻断
        {
            let fx = TempFixture::new("gate_purged");
            let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let vault = env.move_live_osd_to_vault(&ver_dir, true);
            fs::remove_file(vault.join("files").join(OSD_UTILITY_EXE)).unwrap();
            let purged = serde_json::json!({
                "source_version": SUPPORTED_PCMANAGER_VERSION,
                "vaulted_version_paths": [OSD_LAUNCHER_EXE],
                "purged_version_paths": [OSD_UTILITY_EXE],
                "pending_ops": [],
                "pending_purge": null
            });
            fs::write(
                vault.join(PRUNE_STATE_FILE_NAME),
                serde_json::to_vec_pretty(&purged).unwrap(),
            )
            .unwrap();
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(s.hint.contains("永久清空"));
        }

        // 11. 跨版本保险箱阻断
        {
            let fx = TempFixture::new("gate_cross_ver_vault");
            let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let vault = env.move_live_osd_to_vault(&ver_dir, true);
            let old_state = serde_json::json!({
                "source_version": "6.0.2.30",
                "vaulted_version_paths": [OSD_LAUNCHER_EXE, OSD_UTILITY_EXE],
                "purged_version_paths": [],
                "pending_ops": [],
                "pending_purge": null
            });
            fs::write(
                vault.join(PRUNE_STATE_FILE_NAME),
                serde_json::to_vec_pretty(&old_state).unwrap(),
            )
            .unwrap();
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(
                s.blockers
                    .iter()
                    .any(|b| matches!(b, OsdGateBlocker::CrossVersionStateConflict { .. }))
            );
        }

        // 12. 还原时归属 SID 不一致阻断（防止 A 用户状态被 B 用户还原）
        {
            let fx = TempFixture::new("gate_revert_owner_sid");
            let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let (state, _) = apply_switches_with(&env, &ver_dir, false, None).unwrap();
            env.session.process_user_sid = "S-1-5-21-1000-2000-3000-9999".into();
            env.session.console_user_sid = Some("S-1-5-21-1000-2000-3000-9999".into());
            let err = revert_switches_with(&env, &ver_dir, false, &state).unwrap_err();
            let message = format!("{err:#}");
            assert!(message.contains("备份属于其他用户"));
            assert!(!message.contains(&state.owner_user_sid));
            assert!(!message.contains(&env.session.process_user_sid));
            // 重应用同样拒绝跨归属 SID
            assert!(apply_switches_with(&env, &ver_dir, false, Some(&state)).is_err());
            // 还原/重应用被拒后，注册表计数未增加
            assert_eq!(*env.writes_count.borrow(), 1);
        }

        // 13. 签章校验失败（服务或 OSD 组件发布者不符）阻断
        {
            let fx = TempFixture::new("gate_bad_publisher");
            let (mut env, ver_dir, real_svc) = MockEnv::build_valid(&fx.root);
            env.valid_publishers
                .insert(MockEnv::key(&real_svc), "Untrusted Corp".into());
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(
                s.blockers
                    .iter()
                    .any(|b| matches!(b, OsdGateBlocker::MiDeviceServiceMissingOrInvalid(_)))
            );

            let (mut env2, ver_dir2, _) = MockEnv::build_valid(&fx.root.join("sub2"));
            env2.valid_publishers
                .remove(&MockEnv::key(&ver_dir2.join(OSD_LAUNCHER_EXE)));
            let s2 = probe_support_with(&env2, &ver_dir2, false, None);
            assert!(!s2.supported);
            assert!(
                s2.blockers
                    .iter()
                    .any(|b| matches!(b, OsdGateBlocker::OsdBinariesUnavailableOrTampered(_)))
            );
        }

        // 14. NTFS 重解析点（目录/二进制/保险箱）阻断
        {
            let fx = TempFixture::new("gate_reparse");
            let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            env.reparse_paths.push(ver_dir.join(OSD_UTILITY_EXE));
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(
                s.blockers
                    .iter()
                    .any(|b| matches!(b, OsdGateBlocker::OsdBinariesUnavailableOrTampered(_)))
            );
        }

        // 15. 保险箱存在未收敛写前日志（pending_ops）或未登记文件阻断
        {
            let fx = TempFixture::new("gate_pending_vault");
            let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let vault = env.move_live_osd_to_vault(&ver_dir, true);
            let pending = serde_json::json!({
                "source_version": SUPPORTED_PCMANAGER_VERSION,
                "vaulted_version_paths": [OSD_LAUNCHER_EXE, OSD_UTILITY_EXE],
                "purged_version_paths": [],
                "pending_ops": [{"op": "move_to_vault"}],
                "pending_purge": null
            });
            fs::write(
                vault.join(PRUNE_STATE_FILE_NAME),
                serde_json::to_vec_pretty(&pending).unwrap(),
            )
            .unwrap();
            let s = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s.supported);
            assert!(s.hint.contains("未收敛"));

            // 未在 vaulted_version_paths 登记的文件同样拒绝恢复
            let unregistered = serde_json::json!({
                "source_version": SUPPORTED_PCMANAGER_VERSION,
                "vaulted_version_paths": [OSD_LAUNCHER_EXE],
                "purged_version_paths": [],
                "pending_ops": [],
                "pending_purge": null
            });
            fs::write(
                vault.join(PRUNE_STATE_FILE_NAME),
                serde_json::to_vec_pretty(&unregistered).unwrap(),
            )
            .unwrap();
            let s2 = probe_support_with(&env, &ver_dir, false, None);
            assert!(!s2.supported);
            assert!(s2.hint.contains("未在 vaulted_version_paths 登记"));
        }

        // 16. 还原时不支持的 schema 或跨版本状态冲突阻断
        {
            let fx = TempFixture::new("gate_revert_schema_ver");
            let (env, ver_dir, _) = MockEnv::build_valid(&fx.root);
            let (mut bad_schema, _) = apply_switches_with(&env, &ver_dir, false, None).unwrap();
            bad_schema.schema = 99;
            assert!(revert_switches_with(&env, &ver_dir, false, &bad_schema).is_err());

            let mut bad_ver = bad_schema;
            bad_ver.schema = OSD_QUIET_STATE_SCHEMA;
            bad_ver.source_version = "6.0.2.30".into();
            assert!(revert_switches_with(&env, &ver_dir, false, &bad_ver).is_err());
        }
    }

    #[test]
    fn isolated_vault_resolution_extra_reg_values_and_log_tail_states() {
        // 1. 独立保险箱 _bettermipc_vault_6.0.2.47 优先于共享保险箱
        let fx = TempFixture::new("isolated_vault_and_log");
        let (mut env, ver_dir, _) = MockEnv::build_valid(&fx.root);
        let iso_vault = ver_dir
            .parent()
            .unwrap()
            .join(format!("{VAULT_DIR_NAME}_{SUPPORTED_PCMANAGER_VERSION}"));
        let vf = iso_vault.join("files");
        fs::create_dir_all(&vf).unwrap();
        for name in [OSD_LAUNCHER_EXE, OSD_UTILITY_EXE] {
            let src = ver_dir.join(name);
            let dst = vf.join(name);
            fs::rename(&src, &dst).unwrap();
            env.valid_publishers
                .insert(MockEnv::key(&dst), V60247_OSD_PUBLISHER.into());
        }
        let state = serde_json::json!({
            "source_version": SUPPORTED_PCMANAGER_VERSION,
            "vaulted_version_paths": [OSD_LAUNCHER_EXE, OSD_UTILITY_EXE],
            "purged_version_paths": [],
            "pending_ops": [],
            "pending_purge": null
        });
        fs::write(
            iso_vault.join(PRUNE_STATE_FILE_NAME),
            serde_json::to_vec_pretty(&state).unwrap(),
        )
        .unwrap();

        // 2. 日志尾部观测：WaitInfinite 优先于较早的 OSD is not running!
        fs::write(
            &env.log_path,
            concat!(
                "2026-12-30 00:38:40,100 WARNING 13404 osd_monitor.cpp 374: OSD is not running! retry_times: 0\n",
                "2026-12-30 00:38:43,609 INFO 13404 osd_monitor.cpp 354: osd is running. MonitorOSDUtility wait INFINITE !\n"
            ),
        )
        .unwrap();
        let support = probe_support_with(&env, &ver_dir, false, None);
        assert!(support.supported, "{:?}", support.blockers);
        assert_eq!(support.osd_files_source, OsdFilesSource::VaultRestorable);
        assert_eq!(support.log_hint, OsdLogObservation::WaitInfinite);

        // 日志缺失时必须报 Unavailable（绝不把未知当正常）
        fs::remove_file(&env.log_path).unwrap();
        assert_eq!(
            observe_midevice_log_tail(&env.log_path),
            OsdLogObservation::Unavailable
        );

        // 3. 原本不存在 Switch 键但后来存在第三方键值时，还原仅删除三项 OSD 开关而不误删整个键
        {
            let mut r = env.reg.borrow_mut();
            r.key_exists = false;
            r.values = [RegDwordRead::Missing; 3];
            r.extra_values = true;
        }
        let (st, _) = apply_switches_with(&env, &ver_dir, false, None).unwrap();
        revert_switches_with(&env, &ver_dir, false, &st).unwrap();
        let (after_exists, after_vals) = env.read_hkcu_osd_switches().unwrap();
        assert!(after_exists, "存在其他键值时不应误删整个 Switch 键");
        assert_eq!(after_vals, [RegDwordRead::Missing; 3]);
    }

    #[test]
    fn osd_quiet_state_json_backward_compat_and_service_path_parser() {
        #[derive(Debug, Default, Deserialize)]
        struct LegacyWrapper {
            #[serde(default)]
            osd_quiet: Option<OsdQuietState>,
        }
        let legacy: LegacyWrapper = serde_json::from_str("{}").unwrap();
        assert!(legacy.osd_quiet.is_none());

        assert_eq!(
            parse_service_exe_path(
                r#""C:\Program Files (x86)\Timi Personal Computing\MiService\4.1.1.870\MiDeviceService\MiDeviceService.exe" --svc"#
            )
            .unwrap(),
            PathBuf::from(
                r"C:\Program Files (x86)\Timi Personal Computing\MiService\4.1.1.870\MiDeviceService\MiDeviceService.exe"
            )
        );
        assert!(parse_service_exe_path(r"%ProgramFiles%\Mi\MiDeviceService.exe").is_err());
        assert!(parse_service_exe_path(r"C:\Mi\..\MiDeviceService.exe").is_err());
        assert!(parse_service_exe_path(r"relative\MiDeviceService.exe").is_err());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "需本机 MiDeviceService 4.1.1.870 与环境变量 BETTERMIPC_SAMPLE_60247 指向 6.0.2.47 只读样本目录"]
    fn readonly_real_host_diagnostics_and_sample_signatures_do_not_mutate_system() {
        // 严格只读核实本机 MiDeviceService 4.1.1.870、6.0.2.47 只读样本签章、当前会话 SID 与注册表只读读取。
        // 不含任何硬编码用户名或机器专属路径；6.0.2.47 只读样本目录由 BETTERMIPC_SAMPLE_60247 提供。
        let env = RealOsdQuietEnv;

        // 1. 只读校验本机 MiDeviceService 4.1.1.870 门禁通过（从服务注册表动态定位路径，校验真实哈希与签章）
        let mut svc_blockers = Vec::new();
        check_midevice_service_gate(&env, &mut svc_blockers);
        assert!(
            svc_blockers.is_empty(),
            "本机 MiDeviceService 4.1.1.870 门禁异常: {svc_blockers:?}"
        );

        // 2. 只读校验 BETTERMIPC_SAMPLE_60247 样本目录中的 OSDLauncher.exe / OSDUtility.exe 真实哈希与 WinVerifyTrust 签章
        let sample_dir = PathBuf::from(std::env::var_os("BETTERMIPC_SAMPLE_60247").expect(
            "运行本只读集成测试必须设置环境变量 BETTERMIPC_SAMPLE_60247 指向 6.0.2.47 只读样本目录",
        ));
        assert!(
            sample_dir.is_dir(),
            "BETTERMIPC_SAMPLE_60247 指向的目录不存在: {}",
            sample_dir.display()
        );
        verify_exact_binary(
            &env,
            &sample_dir.join(OSD_LAUNCHER_EXE),
            V60247_OSD_LAUNCHER_SIZE,
            V60247_OSD_LAUNCHER_SHA256,
            V60247_OSD_PUBLISHER,
        )
        .unwrap();
        verify_exact_binary(
            &env,
            &sample_dir.join(OSD_UTILITY_EXE),
            V60247_OSD_UTILITY_SIZE,
            V60247_OSD_UTILITY_SHA256,
            V60247_OSD_PUBLISHER,
        )
        .unwrap();

        // 3. 动态只读校验本机 AppId=35 InstallPath（应为 6.0.2.47）与会话 SID
        let reg_install = env
            .query_pcmanager_install_path(SUPPORTED_PCMANAGER_APP_ID)
            .unwrap()
            .expect("应读取到本机 XiaomiPCManager AppId=35 InstallPath");
        assert_eq!(
            reg_install.file_name().and_then(|n| n.to_str()),
            Some(SUPPORTED_PCMANAGER_VERSION),
            "登记目录版本名应为 {SUPPORTED_PCMANAGER_VERSION}: {}",
            reg_install.display()
        );
        let sess = env.query_session_identity().unwrap();
        assert!(
            sess.process_user_sid.starts_with("S-1-5-"),
            "SID={}",
            sess.process_user_sid
        );
        assert_eq!(
            sess.console_user_sid.as_deref(),
            Some(sess.process_user_sid.as_str()),
            "测试会话 SID 应与活动控制台用户一致: {sess:?}"
        );

        // 4. 对动态定位的真实安装目录做严格只读 probe_support：
        //    非提权遇到受保护保险箱时必须诚实 fail closed (VaultAccessDenied)，其余门禁均应通过。
        let support = probe_support(&reg_install, false, None);
        if !support.supported {
            assert!(
                !support.blockers.is_empty()
                    && support
                        .blockers
                        .iter()
                        .all(|b| matches!(b, OsdGateBlocker::VaultAccessDenied(_))),
                "除受保护保险箱未提权阻断外不应存在其他本机门禁失败，实际: {:?}",
                support.blockers
            );
        }
    }
}
