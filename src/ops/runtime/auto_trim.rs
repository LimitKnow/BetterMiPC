//! 事件驱动低开销 WebView2 退托盘自动回收状态机、跨进程互斥与监听控制器。
//!
//! 设计约束：
//! - 默认关闭、按需启用，复用同 exe 显式无参监听模式，绝不安装登录项/计划任务/系统服务。
//! - 仅绑定当前会话内唯一、已验签的 `XiaomiPCManager.exe` 并持有句柄以彻底防止 PID 复用；
//!   主进程退出或收到停止事件立即清理句柄并退出。
//! - 仅使用 `SetWinEventHook(WINEVENT_OUTOFCONTEXT)` + `MsgWaitForMultipleObjectsEx` 实现零轮询，
//!   空闲态 `INFINITE` 阻塞；仅在主窗确认显示后全部阻断可见窗隐藏并稳定满 10 秒时触发一次回收。
//! - 共享内存 `Local\BetterMiPC_AutoTrimState_v1` 严格仅作单向 UI/CLI 展示，不信任其中的任何
//!   路径或 PID 来执行操作；停止与存活判定完全以命名内核对象为准。

#[cfg(windows)]
use super::model::RuntimeOs;
#[cfg(windows)]
use super::model::{
    TrimCancelReason, TrimExecutionOutcome, TrimInvocationMode, find_unique_bound_main_root,
    run_trim_webview_detailed, summarize_windows,
};
#[cfg(any(windows, test))]
use super::model::{
    TrimOutcomeKind, WindowVisibilitySummary, format_bytes, format_signed_byte_delta,
};
#[cfg(windows)]
use super::win32::{
    self, NamedMutexProbe, OwnedNamedMutex, SharedMemoryReader, SharedMemoryWriter, WaitWake,
    Win32RuntimeOs, Win32SafeHandle, WinEventHooks,
};
use anyhow::Result;
#[cfg(windows)]
use anyhow::{Context, bail};
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::time::{Duration, Instant};

/// 主窗口退托盘后默认稳定隐藏延迟（秒）：配合管家自带 `MemoryUsageTargetLevel` 生效，防快速重开与频繁回收。
pub const DEFAULT_STABLE_HIDDEN_SECS: u64 = 10;

/// GUI exe 显式按需无参后台监听标志（绝不接受任意路径/PID 等未校验参数）。
pub const GUI_WATCHER_FLAG: &str = "--auto-trim-webview-watch";

#[cfg(windows)]
const STOP_WAIT_TIMEOUT_MS: u32 = 3_000;
#[cfg(windows)]
const STATE_LOCK_TIMEOUT_MS: u32 = 150;
#[cfg(windows)]
const STARTUP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(windows)]
const HANDSHAKE_READY_PREFIX: &str = "READY";
#[cfg(windows)]
const HANDSHAKE_ACK_LINE: &str = "OK";
#[cfg(windows)]
const HANDSHAKE_ERROR_PREFIX: &str = "ERROR:";

/// 每会话内核对象命名集（单测可注入隔离前缀，绝不与真实会话冲突）。
#[cfg(windows)]
#[derive(Debug, Clone)]
pub(super) struct AutoTrimIpcNames {
    pub watcher_mutex: String,
    pub stop_event: String,
    pub trim_mutex: String,
    pub state_mapping: String,
    pub state_lock: String,
}

#[cfg(windows)]
impl AutoTrimIpcNames {
    pub(super) fn production() -> Self {
        Self {
            watcher_mutex: r"Local\BetterMiPC_AutoTrimWatcher_v1".to_string(),
            stop_event: r"Local\BetterMiPC_AutoTrimStop_v1".to_string(),
            trim_mutex: r"Local\BetterMiPC_WebViewTrim_v1".to_string(),
            state_mapping: r"Local\BetterMiPC_AutoTrimState_v1".to_string(),
            state_lock: r"Local\BetterMiPC_AutoTrimStateLock_v1".to_string(),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test(tag: &str) -> Self {
        let pid = std::process::id();
        Self {
            watcher_mutex: format!(r"Local\BetterMiPC_Test_{pid}_{tag}_Watcher"),
            stop_event: format!(r"Local\BetterMiPC_Test_{pid}_{tag}_Stop"),
            trim_mutex: format!(r"Local\BetterMiPC_Test_{pid}_{tag}_Trim"),
            state_mapping: format!(r"Local\BetterMiPC_Test_{pid}_{tag}_State"),
            state_lock: format!(r"Local\BetterMiPC_Test_{pid}_{tag}_StateLock"),
        }
    }
}

/// 启动后台监听时使用的同一 exe 显式参数形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatcherSpawnKind {
    GuiFlag,
    CliSubcommand,
}

/// 面向 GUI 与 CLI 的只读自动回收状态视图（零敏感路径，含真实待机内存数据）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoTrimStatusView {
    pub running: bool,
    pub access_restricted: bool,
    pub badge_text: String,
    pub badge_tone: String,
    pub status_text: String,
    pub status_tone: String,
    pub detail_report: String,
    pub watcher_pid: Option<u32>,
    pub bound_main_pid: Option<u32>,
    pub watcher_private_ws_bytes: Option<u64>,
    pub trim_count: u32,
    pub skip_count: u32,
    pub stable_hidden_secs: u32,
}

impl AutoTrimStatusView {
    pub fn stopped(note: Option<&str>) -> Self {
        let status_text = match note {
            Some(msg) if !msg.trim().is_empty() => format!("状态：{msg}"),
            _ => "状态：开启后增加一个轻量监听进程，关闭本工具仍有效，退出管家后停止。".to_string(),
        };
        let detail_report = match note {
            Some(msg) if !msg.trim().is_empty() => format!(
                "═══ BetterMiPC 退托盘自动回收 WebView2 状态 ═══\n运行状态: 未运行\n说明: {msg}\n安全边界: 默认关闭，不安装任何开机自启、计划任务或系统服务，保留全部核心互联。"
            ),
            _ => format!(
                "═══ BetterMiPC 退托盘自动回收 WebView2 状态 ═══\n运行状态: 未开启（默认关闭）\n触发规则: 仅在绑定当前会话唯一已验签主进程后，真实主窗口显示并退托盘稳定隐藏 {DEFAULT_STABLE_HIDDEN_SECS} 秒触发一次；重开立即取消，管家退出自动结束。\n安全边界: 不安装任何开机自启、计划任务或系统服务，不触碰独立 Edge 与核心互联，绝不结束进程。"
            ),
        };
        Self {
            running: false,
            access_restricted: false,
            badge_text: "默认关闭".to_string(),
            badge_tone: "neutral".to_string(),
            status_text,
            status_tone: "muted".to_string(),
            detail_report,
            watcher_pid: None,
            bound_main_pid: None,
            watcher_private_ws_bytes: None,
            trim_count: 0,
            skip_count: 0,
            stable_hidden_secs: DEFAULT_STABLE_HIDDEN_SECS as u32,
        }
    }

    pub fn unavailable(reason: &str) -> Self {
        Self {
            running: false,
            access_restricted: false,
            badge_text: "当前不可用".to_string(),
            badge_tone: "warning".to_string(),
            status_text: format!("状态：{reason}"),
            status_tone: "warning".to_string(),
            detail_report: format!(
                "═══ BetterMiPC 退托盘自动回收 WebView2 状态 ═══\n运行状态: 不可用\n原因: {reason}"
            ),
            watcher_pid: None,
            bound_main_pid: None,
            watcher_private_ws_bytes: None,
            trim_count: 0,
            skip_count: 0,
            stable_hidden_secs: DEFAULT_STABLE_HIDDEN_SECS as u32,
        }
    }
}

// =========================================================================
// 1. 平台无关纯事件驱动状态机（核心逻辑与单元测试完全可复现）
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AutoTrimPhase {
    /// 等待真实管家主窗口至少出现一次后再武装（防止首次扫描已隐藏就触发、防止辅助窗误触发）。
    WaitingMainShow,
    /// 已确认真实主窗口显示（武装态）；若此时最小化或仍有可见浮窗，均维持阻断不进入倒计时。
    MainVisible,
    /// 所有阻断可见窗口已消失，正在等待稳定隐藏满延迟；任一可见窗重现或枚举失败立即取消。
    PendingHiddenStable {
        hidden_since_ms: u64,
        deadline_ms: u64,
    },
    /// 本轮隐藏周期已执行过一次回收，保持静默直至主窗口再次真实显示并重新关闭。
    TrimmedWhileHidden,
    /// 本轮隐藏周期因安全门禁/互斥跳过，保持静默直至主窗口再次真实显示并重新关闭。
    SkippedWhileHidden,
}

impl AutoTrimPhase {
    pub(super) fn code(self) -> u32 {
        match self {
            Self::WaitingMainShow => 1,
            Self::MainVisible => 2,
            Self::PendingHiddenStable { .. } => 3,
            Self::TrimmedWhileHidden => 4,
            Self::SkippedWhileHidden => 5,
        }
    }

    pub(super) fn label_from_code(
        code: u32,
        stable_secs: u32,
    ) -> (&'static str, &'static str, String) {
        match code {
            1 => (
                "监听中",
                "success",
                "等待主窗口首次打开并关闭退托盘（初始已隐藏不触发）".to_string(),
            ),
            2 => (
                "监听中",
                "success",
                "主窗口可见（待命，关闭退托盘后自动触发）".to_string(),
            ),
            3 => (
                "稳定等待中",
                "info",
                format!("主窗口已退托盘，稳定隐藏满 {stable_secs} 秒后执行一次回收（重开即取消）"),
            ),
            4 => (
                "监听中",
                "success",
                "本轮隐藏已完成单次回收（不再重复触发，待下次打开并关闭）".to_string(),
            ),
            5 => (
                "监听中",
                "info",
                "本轮隐藏已按门禁安全跳过（待下次打开并关闭）".to_string(),
            ),
            _ => ("监听中", "info", "后台事件驱动监听运行中".to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MachineAction {
    Idle,
    WaitUntilMs(u64),
    ExecuteTrim,
}

#[derive(Debug, Clone)]
pub(super) struct AutoTrimMachine {
    pub phase: AutoTrimPhase,
    pub stable_hidden_ms: u64,
    pub trim_count: u32,
    pub skip_count: u32,
}

impl AutoTrimMachine {
    /// 根据绑定瞬间的一次性初始窗口观测初始化状态机：
    /// 仅当真实主窗口当前可见时进入 `MainVisible`；若初始已隐藏、仅最小化、仅辅助窗或枚举失败，
    /// 均进入 `WaitingMainShow`（绝不在首次扫描隐藏时触发）。
    pub(super) fn new(initial: Result<WindowVisibilitySummary, ()>, stable_hidden_ms: u64) -> Self {
        let phase = match initial {
            Ok(s) if s.has_arming_main => AutoTrimPhase::MainVisible,
            _ => AutoTrimPhase::WaitingMainShow,
        };
        Self {
            phase,
            stable_hidden_ms: stable_hidden_ms.max(1),
            trim_count: 0,
            skip_count: 0,
        }
    }

    pub(super) fn on_window_observation(
        &mut self,
        now_ms: u64,
        obs: Result<WindowVisibilitySummary, ()>,
    ) -> MachineAction {
        match obs {
            Err(()) => {
                // EnumWindows 失败按未知保守处理：取消任何待触发倒计时，绝不把未知当隐藏。
                if matches!(self.phase, AutoTrimPhase::PendingHiddenStable { .. }) {
                    self.phase = AutoTrimPhase::WaitingMainShow;
                }
                MachineAction::Idle
            }
            Ok(s) => match self.phase {
                AutoTrimPhase::WaitingMainShow
                | AutoTrimPhase::TrimmedWhileHidden
                | AutoTrimPhase::SkippedWhileHidden => {
                    if s.has_arming_main {
                        self.phase = AutoTrimPhase::MainVisible;
                    }
                    MachineAction::Idle
                }
                AutoTrimPhase::MainVisible => {
                    if !s.has_blocking_visible {
                        let deadline_ms = now_ms.saturating_add(self.stable_hidden_ms);
                        self.phase = AutoTrimPhase::PendingHiddenStable {
                            hidden_since_ms: now_ms,
                            deadline_ms,
                        };
                        MachineAction::WaitUntilMs(deadline_ms)
                    } else {
                        MachineAction::Idle
                    }
                }
                AutoTrimPhase::PendingHiddenStable { deadline_ms, .. } => {
                    if s.has_arming_main {
                        // 主窗口重开：立即取消倒计时并保持武装待命。
                        self.phase = AutoTrimPhase::MainVisible;
                        MachineAction::Idle
                    } else if s.has_blocking_visible {
                        // 非主窗的阻断可见窗（浮窗/辅助弹窗/最小化）出现：立即取消倒计时并解除武装，
                        // 避免该辅助窗随后隐藏时误触发回收。
                        self.phase = AutoTrimPhase::WaitingMainShow;
                        MachineAction::Idle
                    } else if now_ms >= deadline_ms {
                        MachineAction::ExecuteTrim
                    } else {
                        MachineAction::WaitUntilMs(deadline_ms)
                    }
                }
            },
        }
    }

    pub(super) fn on_timer_check(
        &mut self,
        now_ms: u64,
        latest_obs: Result<WindowVisibilitySummary, ()>,
    ) -> MachineAction {
        self.on_window_observation(now_ms, latest_obs)
    }

    pub(super) fn on_trim_finished(
        &mut self,
        kind: TrimOutcomeKind,
        latest_obs: Option<WindowVisibilitySummary>,
    ) {
        match kind {
            TrimOutcomeKind::Trimmed => {
                self.trim_count = self.trim_count.saturating_add(1);
                self.phase = AutoTrimPhase::TrimmedWhileHidden;
            }
            TrimOutcomeKind::BlockedVisibleWindow => {
                self.skip_count = self.skip_count.saturating_add(1);
                self.phase = if latest_obs.is_some_and(|s| s.has_arming_main) {
                    AutoTrimPhase::MainVisible
                } else {
                    AutoTrimPhase::WaitingMainShow
                };
            }
            TrimOutcomeKind::NoCandidates
            | TrimOutcomeKind::BlockedAmbiguousOrMultiMain
            | TrimOutcomeKind::BlockedEnumError
            | TrimOutcomeKind::CancelledByStop
            | TrimOutcomeKind::BoundRootExited => {
                self.skip_count = self.skip_count.saturating_add(1);
                self.phase = AutoTrimPhase::SkippedWhileHidden;
            }
        }
    }

    pub(super) fn remaining_wait_ms(&self, now_ms: u64) -> Option<u32> {
        match self.phase {
            AutoTrimPhase::PendingHiddenStable { deadline_ms, .. } => {
                Some(deadline_ms.saturating_sub(now_ms).min(u32::MAX as u64) as u32)
            }
            _ => None,
        }
    }
}

// =========================================================================
// 2. 跨进程回收并发互斥锁（手动与自动回收共享，Windows 下使用命名互斥体）
// =========================================================================

#[cfg(windows)]
static IN_PROCESS_TRIM_BUSY: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
pub(super) struct CrossProcessTrimGuard {
    _named: OwnedNamedMutex,
    use_in_process: bool,
}

#[cfg(windows)]
impl CrossProcessTrimGuard {
    pub(super) fn acquire_default() -> Result<Self> {
        Self::acquire_for(&AutoTrimIpcNames::production().trim_mutex, true)
    }

    pub(super) fn acquire_for(mutex_name: &str, use_in_process: bool) -> Result<Self> {
        if use_in_process
            && IN_PROCESS_TRIM_BUSY
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            bail!("已有另一个 WebView2 工作集回收任务正在执行，请等待完成后重试");
        }
        match win32::try_acquire_named_mutex(mutex_name) {
            Ok(Some(named)) => Ok(Self {
                _named: named,
                use_in_process,
            }),
            Ok(None) => {
                if use_in_process {
                    IN_PROCESS_TRIM_BUSY.store(false, Ordering::Release);
                }
                bail!(
                    "已有另一个 BetterMiPC 实例（手动或自动监听）正在执行 WebView2 回收，请稍后重试"
                )
            }
            Err(err) => {
                if use_in_process {
                    IN_PROCESS_TRIM_BUSY.store(false, Ordering::Release);
                }
                Err(err)
            }
        }
    }
}

#[cfg(windows)]
impl Drop for CrossProcessTrimGuard {
    fn drop(&mut self) {
        if self.use_in_process {
            IN_PROCESS_TRIM_BUSY.store(false, Ordering::Release);
        }
    }
}

// =========================================================================
// 3. 页文件共享内存展示状态（短时命名互斥体同步读写，零数据竞争，仅单向展示）
// =========================================================================

#[cfg(windows)]
const SHARED_STATE_MAGIC: u32 = 0x424D_4154; // "BMAT"
#[cfg(windows)]
const SHARED_STATE_VERSION: u32 = 1;
#[cfg(windows)]
const SHARED_TS_CAP: usize = 32;
#[cfg(windows)]
const SHARED_SUMMARY_CAP: usize = 512;

#[cfg(windows)]
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(super) struct SharedStateWire {
    pub magic: u32,
    pub version: u32,
    pub session_id: u32,
    pub phase_code: u32,
    pub watcher_pid: u32,
    pub bound_main_pid: u32,
    pub watcher_create_time_100ns: u64,
    pub bound_main_create_time_100ns: u64,
    pub stable_hidden_secs: u32,
    pub trim_count: u32,
    pub skip_count: u32,
    pub last_trimmed_procs: u32,
    pub last_before_bytes: u64,
    pub last_after_bytes: u64,
    pub last_bytes_known: u32,
    pub ts_len: u32,
    pub summary_len: u32,
    pub _reserved: u32,
    pub last_event_ts: [u8; SHARED_TS_CAP],
    pub last_summary: [u8; SHARED_SUMMARY_CAP],
}

#[cfg(windows)]
impl Default for SharedStateWire {
    fn default() -> Self {
        Self {
            magic: SHARED_STATE_MAGIC,
            version: SHARED_STATE_VERSION,
            session_id: 0,
            phase_code: 0,
            watcher_pid: 0,
            bound_main_pid: 0,
            watcher_create_time_100ns: 0,
            bound_main_create_time_100ns: 0,
            stable_hidden_secs: DEFAULT_STABLE_HIDDEN_SECS as u32,
            trim_count: 0,
            skip_count: 0,
            last_trimmed_procs: 0,
            last_before_bytes: 0,
            last_after_bytes: 0,
            last_bytes_known: 0,
            ts_len: 0,
            summary_len: 0,
            _reserved: 0,
            last_event_ts: [0u8; SHARED_TS_CAP],
            last_summary: [0u8; SHARED_SUMMARY_CAP],
        }
    }
}

#[cfg(windows)]
fn copy_utf8_truncated(dst: &mut [u8], text: &str) -> u32 {
    dst.fill(0);
    let mut end = 0usize;
    for ch in text.chars() {
        let ch_len = ch.len_utf8();
        if end + ch_len > dst.len() {
            break;
        }
        let mut buf = [0u8; 4];
        let encoded = ch.encode_utf8(&mut buf);
        dst[end..end + ch_len].copy_from_slice(encoded.as_bytes());
        end += ch_len;
    }
    end as u32
}

#[cfg(windows)]
fn sanitize_untrusted_display_bytes(buf: &[u8], raw_len: u32) -> String {
    let clamped = (raw_len as usize).min(buf.len());
    let raw = String::from_utf8_lossy(&buf[..clamped]);
    raw.chars()
        .filter(|&c| !c.is_control() || c == ' ')
        .take(220)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(windows)]
pub(super) struct SharedStatePublisher {
    writer: SharedMemoryWriter,
    lock_name: String,
    snapshot: SharedStateWire,
}

#[cfg(windows)]
impl SharedStatePublisher {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn create(
        mapping_name: &str,
        lock_name: &str,
        watcher_pid: u32,
        watcher_ct: u64,
        bound_main_pid: u32,
        bound_main_ct: u64,
        session_id: u32,
        stable_hidden_secs: u32,
    ) -> Result<Self> {
        let writer =
            SharedMemoryWriter::create(mapping_name, std::mem::size_of::<SharedStateWire>())?;
        let mut snapshot = SharedStateWire {
            magic: SHARED_STATE_MAGIC,
            version: SHARED_STATE_VERSION,
            session_id,
            phase_code: AutoTrimPhase::WaitingMainShow.code(),
            watcher_pid,
            bound_main_pid,
            watcher_create_time_100ns: watcher_ct,
            bound_main_create_time_100ns: bound_main_ct,
            stable_hidden_secs,
            ..Default::default()
        };
        snapshot.summary_len =
            copy_utf8_truncated(&mut snapshot.last_summary, "监听已启动，等待主窗口事件");
        let mut publisher = Self {
            writer,
            lock_name: lock_name.to_string(),
            snapshot,
        };
        publisher.commit();
        Ok(publisher)
    }

    pub(super) fn update_phase(&mut self, phase: AutoTrimPhase, ts: &str, summary: Option<&str>) {
        self.snapshot.phase_code = phase.code();
        if !ts.is_empty() {
            self.snapshot.ts_len = copy_utf8_truncated(&mut self.snapshot.last_event_ts, ts);
        }
        if let Some(msg) = summary {
            self.snapshot.summary_len = copy_utf8_truncated(&mut self.snapshot.last_summary, msg);
        }
        self.commit();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_trim_result(
        &mut self,
        phase: AutoTrimPhase,
        trim_count: u32,
        skip_count: u32,
        trimmed_procs: u32,
        before_bytes: u64,
        after_bytes: u64,
        bytes_known: bool,
        ts: &str,
        summary: &str,
    ) {
        self.snapshot.phase_code = phase.code();
        self.snapshot.trim_count = trim_count;
        self.snapshot.skip_count = skip_count;
        self.snapshot.last_trimmed_procs = trimmed_procs;
        self.snapshot.last_before_bytes = before_bytes;
        self.snapshot.last_after_bytes = after_bytes;
        self.snapshot.last_bytes_known = u32::from(bytes_known);
        self.snapshot.ts_len = copy_utf8_truncated(&mut self.snapshot.last_event_ts, ts);
        self.snapshot.summary_len = copy_utf8_truncated(&mut self.snapshot.last_summary, summary);
        self.commit();
    }

    fn commit(&mut self) {
        debug_assert!(self.writer.len() >= std::mem::size_of::<SharedStateWire>());
        let Ok(Some(_guard)) =
            win32::acquire_named_mutex_timed(&self.lock_name, STATE_LOCK_TIMEOUT_MS)
        else {
            return;
        };
        let dst = self.writer.as_ptr().cast::<SharedStateWire>();
        unsafe {
            std::ptr::copy_nonoverlapping(&self.snapshot as *const SharedStateWire, dst, 1);
        }
    }
}

#[cfg(windows)]
pub(super) fn read_shared_state_untrusted(
    mapping_name: &str,
    lock_name: &str,
    expected_session: u32,
) -> Option<SharedStateWire> {
    let _guard = win32::acquire_named_mutex_timed(lock_name, STATE_LOCK_TIMEOUT_MS).ok()??;
    let reader = SharedMemoryReader::open(mapping_name, std::mem::size_of::<SharedStateWire>())?;
    if reader.len() < std::mem::size_of::<SharedStateWire>() {
        return None;
    }
    let mut out = SharedStateWire::default();
    let src = reader.as_ptr().cast::<SharedStateWire>();
    unsafe {
        std::ptr::copy_nonoverlapping(src, &mut out as *mut SharedStateWire, 1);
    }
    if out.magic == SHARED_STATE_MAGIC
        && out.version == SHARED_STATE_VERSION
        && out.session_id == expected_session
    {
        Some(out)
    } else {
        None
    }
}

// =========================================================================
// 4. 状态查询、按需启动、快速停止与独占操作前互斥停止
// =========================================================================

#[cfg(windows)]
pub(super) fn query_status_with_ipc(
    ipc: &AutoTrimIpcNames,
    extra_allowed_exe: Option<&str>,
) -> AutoTrimStatusView {
    let probe = match win32::probe_named_mutex(&ipc.watcher_mutex) {
        Ok(p) => p,
        Err(err) => return AutoTrimStatusView::unavailable(&format!("状态探测失败：{err:#}")),
    };
    match probe {
        NamedMutexProbe::NotRunning => AutoTrimStatusView::stopped(None),
        NamedMutexProbe::RunningAccessDenied => AutoTrimStatusView {
            running: true,
            access_restricted: true,
            badge_text: "监听中（高权限）".to_string(),
            badge_tone: "warning".to_string(),
            status_text: "状态：当前会话已有管理员权限的自动回收监听在运行，请以管理员身份查看详情或停止"
                .to_string(),
            status_tone: "warning".to_string(),
            detail_report: "═══ BetterMiPC 退托盘自动回收 WebView2 状态 ═══\n运行状态: 运行中（高权限实例持有）\n提示: 当前进程未提权，无法读取高权限监听详情或发送停止信号；请使用管理员身份打开 BetterMiPC 停止。".to_string(),
            watcher_pid: None,
            bound_main_pid: None,
            watcher_private_ws_bytes: None,
            trim_count: 0,
            skip_count: 0,
            stable_hidden_secs: DEFAULT_STABLE_HIDDEN_SECS as u32,
        },
        NamedMutexProbe::RunningAccessible => {
            let current_session = Win32RuntimeOs.current_session_id().ok();
            let raw_state = current_session.and_then(|sess| {
                read_shared_state_untrusted(&ipc.state_mapping, &ipc.state_lock, sess)
            });

            let Some(state) = raw_state else {
                return AutoTrimStatusView {
                    running: true,
                    access_restricted: false,
                    badge_text: "监听中".to_string(),
                    badge_tone: "success".to_string(),
                    status_text: "状态：后台自动回收监听运行中（状态区暂不可读或初始化中，可随时点击停止）"
                        .to_string(),
                    status_tone: "info".to_string(),
                    detail_report: "═══ BetterMiPC 退托盘自动回收 WebView2 状态 ═══\n运行状态: 运行中（已检测到会话单实例监听互斥体）\n提示: 共享展示区暂不可读，仍可随时安全停止。".to_string(),
                    watcher_pid: None,
                    bound_main_pid: None,
                    watcher_private_ws_bytes: None,
                    trim_count: 0,
                    skip_count: 0,
                    stable_hidden_secs: DEFAULT_STABLE_HIDDEN_SECS as u32,
                };
            };

            let stable_secs = state.stable_hidden_secs.clamp(1, 300);
            let (badge_text, badge_tone, phase_desc) =
                AutoTrimPhase::label_from_code(state.phase_code, stable_secs);
            let last_ts = sanitize_untrusted_display_bytes(&state.last_event_ts, state.ts_len);
            let last_summary =
                sanitize_untrusted_display_bytes(&state.last_summary, state.summary_len);

            // 仅当 OS 独立核验 watcher_pid + create_time + 会话 + BetterMiPC 标准可执行文件名（含带版本号待发布名）全部匹配后才展示真实内存。
            let extra: Vec<&str> = extra_allowed_exe.into_iter().collect();
            let verified_ws = current_session.and_then(|sess| {
                win32::query_verified_watcher_private_ws(
                    state.watcher_pid,
                    state.watcher_create_time_100ns,
                    sess,
                    &extra,
                )
            });

            let mem_inline = match verified_ws {
                Some(b) => format!("监听内存 {}", format_bytes(b)),
                None => "监听内存 待核实".to_string(),
            };
            let main_pid_part = if state.bound_main_pid > 0 {
                format!("绑定管家 PID={}", state.bound_main_pid)
            } else {
                "绑定管家 待核实".to_string()
            };
            let trim_stat = if state.trim_count > 0 {
                if state.last_bytes_known != 0 {
                    format!(
                        "已自动回收 {} 次（最近 {} -> {}，{}）",
                        state.trim_count,
                        format_bytes(state.last_before_bytes),
                        format_bytes(state.last_after_bytes),
                        format_signed_byte_delta(state.last_before_bytes, state.last_after_bytes)
                    )
                } else {
                    format!("已自动回收 {} 次", state.trim_count)
                }
            } else {
                "已自动回收 0 次".to_string()
            };

            let status_text = format!(
                "状态：运行中 · {main_pid_part} · {mem_inline} · {phase_desc} · {trim_stat}"
            );

            let mut detail_lines = vec![
                "═══ BetterMiPC 退托盘自动回收 WebView2 状态 ═══".to_string(),
                format!("运行状态: 运行中（事件驱动零轮询，稳定隐藏 {stable_secs} 秒后单次触发）"),
                format!(
                    "监听进程: {} | {mem_inline}",
                    if state.watcher_pid > 0 && verified_ws.is_some() {
                        format!("PID={}", state.watcher_pid)
                    } else {
                        "已核实会话互斥体活跃".to_string()
                    }
                ),
                format!("绑定目标: {main_pid_part}（管家退出即自动结束监听）"),
                format!("当前阶段: {phase_desc}"),
                format!(
                    "累计统计: 成功自动回收 {} 次 | 安全跳过 {} 次",
                    state.trim_count, state.skip_count
                ),
            ];
            if !last_summary.is_empty() {
                if !last_ts.is_empty() {
                    detail_lines.push(format!("最近动态 ({last_ts}): {last_summary}"));
                } else {
                    detail_lines.push(format!("最近动态: {last_summary}"));
                }
            }
            detail_lines.push(
                "安全边界: 关闭 BetterMiPC 设置窗仍持续生效；不安装任何登录项、计划任务或系统服务，随时可点击停止。"
                    .to_string(),
            );

            AutoTrimStatusView {
                running: true,
                access_restricted: false,
                badge_text: badge_text.to_string(),
                badge_tone: badge_tone.to_string(),
                status_text,
                status_tone: if state.phase_code == 3 {
                    "info".to_string()
                } else {
                    "success".to_string()
                },
                detail_report: detail_lines.join("\n"),
                watcher_pid: verified_ws.map(|_| state.watcher_pid),
                bound_main_pid: (state.bound_main_pid > 0).then_some(state.bound_main_pid),
                watcher_private_ws_bytes: verified_ws,
                trim_count: state.trim_count,
                skip_count: state.skip_count,
                stable_hidden_secs: stable_secs,
            }
        }
    }
}

#[cfg(windows)]
pub fn query_status() -> AutoTrimStatusView {
    query_status_with_ipc(&AutoTrimIpcNames::production(), None)
}

#[cfg(not(windows))]
pub fn query_status() -> AutoTrimStatusView {
    AutoTrimStatusView::unavailable("当前运行环境非 Windows，不支持退托盘自动回收监听")
}

/// 通过命名停止事件与命名互斥体快速安全停止当前会话监听（绝不信任共享内存 PID，绝不强杀进程）。
#[cfg(windows)]
pub(super) fn stop_watcher_with_ipc(
    ipc: &AutoTrimIpcNames,
    timeout_ms: u32,
) -> Result<(bool, AutoTrimStatusView)> {
    match win32::probe_named_mutex(&ipc.watcher_mutex)? {
        NamedMutexProbe::NotRunning => {
            return Ok((
                false,
                AutoTrimStatusView::stopped(Some("当前未运行自动回收监听")),
            ));
        }
        NamedMutexProbe::RunningAccessDenied => {
            bail!(
                "停止失败：当前会话中的自动回收监听由更高权限实例持有（权限不足，Win32 error 5），请以管理员身份打开 BetterMiPC 后再点击停止"
            );
        }
        NamedMutexProbe::RunningAccessible => {}
    }

    let _ = win32::signal_named_event(&ipc.stop_event)?;
    let released = win32::wait_named_mutex_released(&ipc.watcher_mutex, timeout_ms)?;
    if !released {
        bail!(
            "停止失败：已发送停止信号，但后台监听进程未在 {} 秒内释放单实例锁。请稍后重试停止或点击「复查状态」核对",
            (timeout_ms as f64 / 1000.0).ceil() as u32
        );
    }
    Ok((
        true,
        AutoTrimStatusView::stopped(Some("已停止 WebView2 自动回收监听，未残留后台监听进程")),
    ))
}

#[cfg(windows)]
pub fn stop_watcher() -> Result<AutoTrimStatusView> {
    let (_, view) = stop_watcher_with_ipc(&AutoTrimIpcNames::production(), STOP_WAIT_TIMEOUT_MS)?;
    Ok(view)
}

#[cfg(not(windows))]
pub fn stop_watcher() -> Result<AutoTrimStatusView> {
    Ok(AutoTrimStatusView::unavailable(
        "当前运行环境非 Windows，未运行自动回收监听",
    ))
}

/// 供 `apply_all` / `revert_all` 等独占本机操作在持锁后调用：
/// 若当前会话有自动回收监听正在运行，主动快速停止以避免响应 `WM_CLOSE` 或产生句柄/状态冲突。
#[cfg(windows)]
pub fn stop_watcher_for_exclusive_op() -> Result<bool> {
    let (stopped, _) =
        stop_watcher_with_ipc(&AutoTrimIpcNames::production(), STOP_WAIT_TIMEOUT_MS)?;
    Ok(stopped)
}

#[cfg(not(windows))]
pub fn stop_watcher_for_exclusive_op() -> Result<bool> {
    Ok(false)
}

/// 拉起同一个 exe 的显式按需无参后台监听进程，使用 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 严格隔离句柄
/// （绝不让子进程继承调用方的重定向 stdout/stderr 管道），并通过双向匿名管道（`READY` -> `OK`）完成可靠握手；
/// 超时或失败仅关闭该子进程管道使其自行退出，绝不触碰并发竞争者的全局停止事件。
#[cfg(windows)]
pub fn start_watcher(kind: WatcherSpawnKind) -> Result<AutoTrimStatusView> {
    use std::io::{BufRead, BufReader, Read, Write};

    let ipc = AutoTrimIpcNames::production();
    match win32::probe_named_mutex(&ipc.watcher_mutex)? {
        NamedMutexProbe::RunningAccessible => {
            return Ok(query_status_with_ipc(&ipc, None));
        }
        NamedMutexProbe::RunningAccessDenied => {
            bail!("当前会话已有管理员权限的自动回收监听正在运行，无需重复启动");
        }
        NamedMutexProbe::NotRunning => {}
    }

    // 启动子进程前先在当前进程执行完整前置核验（已登记安装/签名/非离线/保险箱/唯一主进程/无独占锁）。
    let version_dir = crate::ops::ensure_runtime_action_allowed(None, false)?;
    let _op_lock = crate::infra::backup::OperationLock::acquire_for_runtime_strict(&version_dir)
        .context("检测到 BetterMiPC 正在执行应用/还原或其他独占操作，请等待完成后再开启自动回收")?;
    let _sys_lock = crate::infra::backup::OperationLock::acquire_system()
        .context("检测到 BetterMiPC 正在执行系统级操作，请等待完成后再开启自动回收")?;
    let _trim_lock = CrossProcessTrimGuard::acquire_default()?;
    let target = super::validate_registered_runtime_target(&version_dir)?;
    let bound = find_unique_bound_main_root(&target, &Win32RuntimeOs)?;
    // 同步预检一次 EnumWindows 可用性，确保失败立即反馈，绝不拉起不可用后台进程。
    let _ = Win32RuntimeOs.list_top_level_windows(&[bound.pid])?;
    // 释放预检期间的互斥锁，交由独立监听进程接管运行期互斥。
    drop(_trim_lock);
    drop(_sys_lock);
    drop(_op_lock);

    let exe = std::env::current_exe().context("无法解析当前 BetterMiPC 可执行文件路径")?;
    let args: &[&str] = match kind {
        WatcherSpawnKind::GuiFlag => &[GUI_WATCHER_FLAG],
        WatcherSpawnKind::CliSubcommand => &["auto-trim", "watch", "--handshake"],
    };

    let mut child = win32::spawn_detached_with_explicit_pipes(&exe, args)?;
    let mut child_stdin = child.stdin_w.take().context("无法建立后台监听确认管道")?;
    let stdout = child
        .stdout_r
        .take()
        .context("无法读取后台监听启动握手管道")?;

    let (tx, rx) = std::sync::mpsc::channel::<Result<String, String>>();
    std::thread::Builder::new()
        .name("bettermipc-autotrim-handshake".to_string())
        .spawn(move || {
            let mut limited = BufReader::new(stdout.take(1024));
            let mut line = String::new();
            let res = match limited.read_line(&mut line) {
                Ok(0) => Err("后台监听进程在完成初始化前提前退出".to_string()),
                Ok(_) => Ok(line.trim().to_string()),
                Err(e) => Err(format!("读取后台监听握手结果失败: {e}")),
            };
            let _ = tx.send(res);
        })
        .context("创建监听握手读取线程失败")?;

    let handshake = match rx.recv_timeout(STARTUP_HANDSHAKE_TIMEOUT) {
        Ok(Ok(line)) => line,
        Ok(Err(err)) => {
            drop(child_stdin);
            let _ = child.wait_bounded(500);
            bail!("{err}");
        }
        Err(_) => {
            // 关闭 stdin 确认管道：子进程即使后续走到 READY 也会因写失败或读到 EOF 而立即自行退出，
            // 绝不误触其他并发合法实例的停止事件，也不留下失控常驻监听。
            drop(child_stdin);
            let _ = child.wait_bounded(300);
            bail!(
                "启动后台自动回收监听超时（5 秒内未完成握手），已撤销本次确认通道并确保未确认子进程自动退出"
            );
        }
    };

    if handshake == HANDSHAKE_READY_PREFIX {
        // 回写显式确认，随后释放管道和子进程句柄（Windows 下不会终止独立子进程）。
        writeln!(child_stdin, "{HANDSHAKE_ACK_LINE}")
            .and_then(|()| child_stdin.flush())
            .context("向后台监听写入启动确认失败")?;
        drop(child_stdin);
        drop(child);
        Ok(query_status_with_ipc(&ipc, None))
    } else if let Some(msg) = handshake.strip_prefix(HANDSHAKE_ERROR_PREFIX) {
        drop(child_stdin);
        let _ = child.wait_bounded(500);
        bail!("{}", msg.trim());
    } else {
        drop(child_stdin);
        let _ = child.wait_bounded(500);
        bail!("后台监听返回异常握手内容，已撤销确认通道并中止启动");
    }
}

#[cfg(not(windows))]
pub fn start_watcher(_kind: WatcherSpawnKind) -> Result<AutoTrimStatusView> {
    anyhow::bail!("当前运行环境非 Windows，不支持开启自动回收监听")
}

// =========================================================================
// 5. 监听进程本体（显式按需无参模式，零轮询事件循环）
// =========================================================================

#[cfg(windows)]
pub(super) fn read_bounded_handshake_ack<R: std::io::Read>(reader: &mut R) -> Result<()> {
    let mut buf = [0u8; 16];
    let mut len = 0usize;
    while len < buf.len() {
        let mut byte = [0u8; 1];
        let n = reader.read(&mut byte).context("等待父进程握手确认失败")?;
        if n == 0 {
            break;
        }
        buf[len] = byte[0];
        len += 1;
        if byte[0] == b'\n' {
            break;
        }
    }
    let slice = &buf[..len];
    if slice == b"OK\n" || slice == b"OK\r\n" || slice == b"OK" {
        return Ok(());
    }
    bail!("未收到父进程有效启动确认（父进程已取消、超时或确认输入异常），监听已主动退出");
}

#[cfg(windows)]
fn complete_pipe_ready_handshake() -> Result<()> {
    use std::io::Write;
    {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{HANDSHAKE_READY_PREFIX}").context("写入后台监听就绪握手失败")?;
        out.flush().context("刷盘后台监听就绪握手失败")?;
    }
    let mut stdin = std::io::stdin().lock();
    read_bounded_handshake_ack(&mut stdin)
}

#[cfg(windows)]
fn emit_pipe_error_best_effort(err: &anyhow::Error) {
    use std::io::Write;
    let single_line = format!("{err:#}").replace(['\r', '\n'], " ");
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{HANDSHAKE_ERROR_PREFIX} {single_line}");
    let _ = out.flush();
}

#[cfg(windows)]
pub(super) enum LoopTriggerControl {
    Continue,
    ExitWatcher,
}

/// 可复用且可被本进程自测直接驱动的真实 Win32 `SetWinEventHook` + `MsgWaitForMultipleObjectsEx` 事件循环。
/// 严格先安装 WinEvent 钩子再读取初始窗口态，避免两者间隙内关闭主窗被漏掉。
/// 生产模式下 `on_trigger` 执行带完整门禁与互斥锁的回收；单测可注入无操作回调验证真实窗口事件流且绝不执行回收。
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(super) fn run_win32_event_loop<F>(
    bound_main_pid: u32,
    bound_main_handle: &Win32SafeHandle,
    stop_event: &Win32SafeHandle,
    os: &dyn RuntimeOs,
    stable_hidden_ms: u64,
    mut publisher: Option<&mut SharedStatePublisher>,
    on_ready: impl FnOnce() -> Result<()>,
    mut on_trigger: F,
) -> Result<()>
where
    F: FnMut(&mut AutoTrimMachine, Option<&mut SharedStatePublisher>) -> LoopTriggerControl,
{
    // 必须先装 WinEvent 钩子再执行初始 EnumWindows，确保安装到读取期间的窗口变化进入消息队列不会漏掉。
    let _hooks = WinEventHooks::install_for_pid(bound_main_pid)?;
    let initial_obs = os
        .list_top_level_windows(&[bound_main_pid])
        .map(|wins| summarize_windows(&wins))
        .map_err(|_| ());
    if initial_obs.is_err() {
        bail!("初始 EnumWindows 枚举主程序窗口失败，无法安全启用自动回收监听");
    }

    let start_instant = Instant::now();
    let mut machine = AutoTrimMachine::new(initial_obs, stable_hidden_ms);
    if let Some(pub_ref) = publisher.as_deref_mut() {
        let now_ts = os.now_local().format_ymd_hms();
        let init_msg = match machine.phase {
            AutoTrimPhase::MainVisible => {
                "已绑定管家主进程，当前主窗口可见（关闭退托盘后自动触发）"
            }
            _ => "已绑定管家主进程，当前未见主窗口（等待下次打开并关闭退托盘后再触发）",
        };
        pub_ref.update_phase(machine.phase, &now_ts, Some(init_msg));
    }

    on_ready()?;

    loop {
        if bound_main_handle.is_signaled() || stop_event.is_signaled() {
            break;
        }

        let had_win_event = win32::drain_win_events();
        let now_ms = start_instant.elapsed().as_millis() as u64;
        if had_win_event {
            let prev_phase = machine.phase;
            let obs = os
                .list_top_level_windows(&[bound_main_pid])
                .map(|wins| summarize_windows(&wins))
                .map_err(|_| ());
            let action = machine.on_window_observation(now_ms, obs);
            if machine.phase != prev_phase
                && let Some(pub_ref) = publisher.as_deref_mut()
            {
                let ts = os.now_local().format_ymd_hms();
                let note = match (prev_phase, machine.phase) {
                    (AutoTrimPhase::PendingHiddenStable { .. }, AutoTrimPhase::MainVisible) => {
                        Some("检测到主窗口重新打开，已立即取消本轮回收")
                    }
                    (AutoTrimPhase::PendingHiddenStable { .. }, AutoTrimPhase::WaitingMainShow) => {
                        Some("检测到可见浮窗/辅助窗或窗口枚举受限，已取消本轮回收")
                    }
                    (_, AutoTrimPhase::PendingHiddenStable { .. }) => {
                        Some("主窗口已关闭退托盘，开始稳定隐藏计时")
                    }
                    (_, AutoTrimPhase::MainVisible) => Some("主窗口已打开，进入待命状态"),
                    _ => None,
                };
                pub_ref.update_phase(machine.phase, &ts, note);
            }
            if matches!(action, MachineAction::ExecuteTrim) {
                if bound_main_handle.is_signaled() || stop_event.is_signaled() {
                    break;
                }
                if matches!(
                    on_trigger(&mut machine, publisher.as_deref_mut()),
                    LoopTriggerControl::ExitWatcher
                ) {
                    break;
                }
                continue;
            }
        }

        // 若稳定隐藏倒计时已到期，执行最后一次实时窗口复核后再决定是否触发。
        if let Some(0) = machine.remaining_wait_ms(now_ms) {
            if bound_main_handle.is_signaled() || stop_event.is_signaled() {
                break;
            }
            let prev_phase = machine.phase;
            let obs = os
                .list_top_level_windows(&[bound_main_pid])
                .map(|wins| summarize_windows(&wins))
                .map_err(|_| ());
            let action = machine.on_timer_check(now_ms, obs);
            if matches!(action, MachineAction::ExecuteTrim) {
                if matches!(
                    on_trigger(&mut machine, publisher.as_deref_mut()),
                    LoopTriggerControl::ExitWatcher
                ) {
                    break;
                }
                continue;
            } else if machine.phase != prev_phase
                && let Some(pub_ref) = publisher.as_deref_mut()
            {
                let ts = os.now_local().format_ymd_hms();
                pub_ref.update_phase(
                    machine.phase,
                    &ts,
                    Some("稳定等待到期复核发现窗口已变化，已取消本轮回收"),
                );
            }
        }

        let now_after = start_instant.elapsed().as_millis() as u64;
        let timeout_ms = machine
            .remaining_wait_ms(now_after)
            .unwrap_or(win32::WAIT_INFINITE);
        match win32::wait_for_watcher_wake(bound_main_handle, stop_event, timeout_ms)? {
            WaitWake::BoundProcessExited | WaitWake::StopSignaled => break,
            WaitWake::WindowMessage | WaitWake::Timeout => {}
        }
    }

    Ok(())
}

#[cfg(windows)]
fn execute_auto_trim_cycle(
    ipc: &AutoTrimIpcNames,
    bound_pid: u32,
    bound_ct: u64,
    bound_handle: &Win32SafeHandle,
    stop_event: &Win32SafeHandle,
    stable_hidden_secs: u64,
) -> Result<TrimExecutionOutcome> {
    // 每次自动回收前都必须重新核验本机登记目录、签名、保险箱/服务状态与互斥锁，防运行期状态漂移。
    let version_dir = crate::ops::ensure_runtime_action_allowed(None, false)?;
    let _op_lock = crate::infra::backup::OperationLock::acquire_for_runtime_strict(&version_dir)
        .context("检测到 BetterMiPC 正在执行应用/还原或其他独占操作，已跳过本轮自动回收")?;
    let _sys_lock = crate::infra::backup::OperationLock::acquire_system()
        .context("检测到 BetterMiPC 正在执行系统级操作，已跳过本轮自动回收")?;
    let _trim_lock = CrossProcessTrimGuard::acquire_for(&ipc.trim_mutex, true)?;
    let target = super::validate_registered_runtime_target(&version_dir)?;

    let cancel_check = || {
        if stop_event.is_signaled() {
            Some(TrimCancelReason::StopRequested)
        } else if bound_handle.is_signaled() {
            Some(TrimCancelReason::BoundProcessExited)
        } else {
            None
        }
    };

    run_trim_webview_detailed(
        &target,
        &Win32RuntimeOs,
        TrimInvocationMode::AutoOnHide {
            bound_root_pid: bound_pid,
            bound_root_create_time_100ns: bound_ct,
            stable_hidden_secs,
        },
        &cancel_check,
    )
}

/// 独立监听进程入口（供 `BetterMiPC_GUI --auto-trim-webview-watch` 与 `BetterMiPC_CLI auto-trim watch` 共用）。
/// 绝不读取任何外部未校验参数，始终独立核验 HKLM 登记安装、签名、保险箱与当前会话唯一主进程。
/// 当 `require_pipe_handshake == true` 且标准输入/输出为双向匿名管道时，强制完成 `READY` -> `OK` 可靠握手；
/// 当由用户在终端直接执行 `BetterMiPC_CLI auto-trim watch`（`require_pipe_handshake == false`）时，打印就绪提示并以前台方式运行。
#[cfg(windows)]
pub fn run_watcher_blocking(require_pipe_handshake: bool) -> Result<()> {
    let ipc = AutoTrimIpcNames::production();
    let use_pipe_handshake = require_pipe_handshake && win32::stdio_both_pipes();
    let res = run_watcher_blocking_inner(&ipc, use_pipe_handshake);
    if let Err(ref err) = res
        && use_pipe_handshake
    {
        emit_pipe_error_best_effort(err);
    }
    res
}

#[cfg(windows)]
fn run_watcher_blocking_inner(ipc: &AutoTrimIpcNames, use_pipe_handshake: bool) -> Result<()> {
    // 1. 单实例互斥体（同会话仅允许一个监听实例）。
    let Some(_watcher_mutex) = win32::try_acquire_named_mutex(&ipc.watcher_mutex)? else {
        bail!("当前会话已有自动回收监听进程正在运行，已拒绝重复启动");
    };

    // 2. 完整入口核验（已登记安装、签名、非 files_only、无跨版本锁/损坏保险箱/半移入，且未与 Apply/Revert 并发）。
    let version_dir = crate::ops::ensure_runtime_action_allowed(None, false)?;
    let _op_check =
        crate::infra::backup::OperationLock::acquire_for_runtime_strict(&version_dir)
            .context("检测到 BetterMiPC 正在执行应用/还原或其他独占操作，无法启动自动回收监听")?;
    let _sys_check = crate::infra::backup::OperationLock::acquire_system()
        .context("检测到 BetterMiPC 正在执行系统级操作，无法启动自动回收监听")?;
    let target = super::validate_registered_runtime_target(&version_dir)?;

    // 3. 在当前会话内绑定唯一、已核验的管家主进程，并持有进程句柄防 PID 复用。
    let bound = find_unique_bound_main_root(&target, &Win32RuntimeOs)?;
    let bound_handle = win32::open_bound_main_process(
        bound.pid,
        bound.create_time_100ns,
        &bound.exe_path,
        bound.session_id,
    )?;
    // 启动校验完毕即释放操作锁，监听空闲期不阻挡应用/还原；实际回收瞬间再非阻塞获取。
    drop(_sys_check);
    drop(_op_check);

    // 4. 在持有单实例互斥体后创建并重置快速停止事件与短时互斥保护的单向状态共享内存。
    let stop_event = win32::create_and_reset_named_event(&ipc.stop_event)?;
    let (self_pid, self_ct, self_session) = win32::current_process_identity()?;
    let mut publisher = SharedStatePublisher::create(
        &ipc.state_mapping,
        &ipc.state_lock,
        self_pid,
        self_ct,
        bound.pid,
        bound.create_time_100ns,
        self_session,
        DEFAULT_STABLE_HIDDEN_SECS as u32,
    )?;

    run_win32_event_loop(
        bound.pid,
        &bound_handle,
        &stop_event,
        &Win32RuntimeOs,
        DEFAULT_STABLE_HIDDEN_SECS * 1000,
        Some(&mut publisher),
        || {
            if use_pipe_handshake {
                complete_pipe_ready_handshake()?;
            } else {
                println!(
                    "✓ WebView2 自动回收监听已启动（监听 PID={self_pid}，绑定管家 PID={}，稳定隐藏 {} 秒后单次触发，管家退出或运行 auto-trim stop 自动结束）",
                    bound.pid, DEFAULT_STABLE_HIDDEN_SECS
                );
            }
            Ok(())
        },
        |machine, pub_opt| {
            let now_ts = Win32RuntimeOs.now_local().format_ymd_hms();
            match execute_auto_trim_cycle(
                ipc,
                bound.pid,
                bound.create_time_100ns,
                &bound_handle,
                &stop_event,
                DEFAULT_STABLE_HIDDEN_SECS,
            ) {
                Ok(outcome) => {
                    let latest_obs = Win32RuntimeOs
                        .list_top_level_windows(&[bound.pid])
                        .ok()
                        .map(|w| summarize_windows(&w));
                    machine.on_trim_finished(outcome.kind, latest_obs);
                    if let Some(p) = pub_opt {
                        p.record_trim_result(
                            machine.phase,
                            machine.trim_count,
                            machine.skip_count,
                            outcome.trimmed_count as u32,
                            outcome.pws_before_bytes,
                            outcome.pws_after_bytes,
                            outcome.pws_paired > 0,
                            &now_ts,
                            &outcome.short_summary,
                        );
                    }
                    if outcome.bound_root_exited || outcome.cancelled_by_stop {
                        LoopTriggerControl::ExitWatcher
                    } else {
                        LoopTriggerControl::Continue
                    }
                }
                Err(err) => {
                    // 服务/保险箱/身份复核失败或与独占操作互斥：安全跳过本次，绝不误回收。
                    machine.on_trim_finished(TrimOutcomeKind::BlockedAmbiguousOrMultiMain, None);
                    if let Some(p) = pub_opt {
                        let msg = format!(
                            "本轮自动回收已按门禁跳过：{}",
                            format!("{err:#}").replace(['\r', '\n'], " ")
                        );
                        p.record_trim_result(
                            machine.phase,
                            machine.trim_count,
                            machine.skip_count,
                            0,
                            0,
                            0,
                            false,
                            &now_ts,
                            &msg,
                        );
                    }
                    LoopTriggerControl::Continue
                }
            }
        },
    )
}

#[cfg(not(windows))]
pub fn run_watcher_blocking(_emit_handshake: bool) -> Result<()> {
    anyhow::bail!("当前运行环境非 Windows，不支持运行自动回收监听")
}
