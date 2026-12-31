//! 目标版本目录子树内 Windows 服务的只读发现、按依赖拓扑同句柄复核临时停止与保证恢复模块。
//!
//! 安全边界：
//! 1. 仅限可执行文件真实规范路径严格位于已验签当前版本目录子树内的 Win32 服务
//!    （拒绝内核/文件系统驱动 `Type < 0x10`、重解析点、相对路径与目录外路径）。
//! 2. 显式排除独立外部核心/AI 服务（`MiService`、`MiDeviceService`、`AIService`），绝不按名称全局停服，
//!    绝不修改任何核心服务的启动类型或删除核心服务。
//! 3. 每次实际停止与实际恢复启动均在同一 SCM 服务句柄上复核服务类型、规范二进制路径与原预期映像严格一致、
//!    无重解析点、`DeleteFlag`、启动类型与当前实时状态；无法核实或路径漂移时必须跳过并保护其进程不被强杀。
//! 4. 仅原本处于 `RUNNING`、可重启（非 `disabled`）且本次确实向 SCM 发出停止并被接受的服务负恢复义务；
//!    原已停、暂停（`PAUSED`）、已禁用、`STOP_PENDING`、`START_PENDING` 及竞态已停/消失均不得记成临时停止。
//! 5. 若 `STOP` 已被 SCM 接受但等待进入 `STOPPED` 超时或后续查询失败，保留待恢复义务、纳入进程强杀保护，
//!    并在最终恢复阶段做有限复查/恢复与如实报告。
//! 6. 将所有已识别的目录内 SCM 服务映像均纳入直接强杀排除集（包括原已停或本次已停服务），防止停服快照后
//!    再次拉起的服务（如 `handoff_service` -> `handoff_svc.exe`）被当成普通子进程强杀；再次运行的服务统一走
//!    SCM 有限复核停止与报告。

use crate::infra::process::{
    self, path_is_strictly_under_ci, verify_path_strictly_in_dir_no_reparse,
};
use crate::patches::background_opt::parse_service_image_binary;
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 独立安装于版本目录之外、绝不可纳入版本子树临时停服范围的外部服务名（纵深防御）。
const EXTERNAL_EXCLUDED_SERVICES: &[&str] = &["MiService", "MiDeviceService", "AIService"];

pub(crate) fn is_external_excluded_service(name: &str) -> bool {
    EXTERNAL_EXCLUDED_SERVICES
        .iter()
        .any(|s| s.eq_ignore_ascii_case(name))
}

fn canon_eq_ci(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceLiveState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    Paused,
    Other(u32),
}

impl ServiceLiveState {
    pub fn is_active(self) -> bool {
        !matches!(self, Self::Stopped)
    }

    pub fn is_running_or_starting(self) -> bool {
        matches!(self, Self::Running | Self::StartPending)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSubtreeService {
    pub name: String,
    pub binary_path: PathBuf,
    pub service_pid: Option<u32>,
    pub state: ServiceLiveState,
    pub start_mode: String,
    pub delete_flag: bool,
    pub dependencies: Vec<String>,
    pub active_dependents: Vec<String>,
    pub dependents_query_error: Option<String>,
}

/// 因存在外部活动依赖、依赖查询受限、待删、非 RUNNING/已禁用、路径漂移或 SCM 停服失败/未决而被保护、
/// 禁止后续进程全扫强杀的服务进程描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedUnstoppedService {
    pub name: String,
    pub binary_path: PathBuf,
    pub service_pid: Option<u32>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KnownSubtreeService {
    name: String,
    binary_path: PathBuf,
    service_pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendedService {
    pub name: String,
    pub binary_path: PathBuf,
    pub orig_start_mode: String,
    pub was_running: bool,
    /// `ControlService(STOP)` 已被 SCM 接受，但等待 `STOPPED` 超时或后续查询失败；
    /// 保留待恢复义务，同时保护进程并在恢复阶段有限复查与报告。
    pub uncertain_stop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServiceStopOutcome {
    /// 同一 SCM 句柄复核路径/状态通过，原状态确为可重启的 `RUNNING`，发出 `STOP` 且已确认进入 `STOPPED`。
    Stopped { orig_start_mode: String },
    /// 同一 SCM 句柄复核通过并向原 `RUNNING` 服务发出了 `STOP` 且已被 SCM 接受，
    /// 但等待 `STOPPED` 超时或后续查询失败：保留待恢复义务、保护进程并报告。
    StopAcceptedUncertain {
        orig_start_mode: String,
        reason: String,
    },
    /// 同一句柄复核发现路径漂移/无法核实/含重解析点/待删/已禁用/非 RUNNING/存在活动依赖，
    /// 或竞态已停/不存在：未向 SCM 发出停止（无恢复义务）。
    Skipped {
        reason: String,
        protect_process: bool,
    },
    /// 打开服务句柄失败或 SCM 拒绝停止请求（未接受停止，无恢复义务，但进程仍受保护禁止强杀）。
    StopRejected { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServiceStartOutcome {
    Started,
    AlreadyRunning,
    SkippedByPolicy(String),
    SkippedUnavailable(String),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResurgentRecheckReport {
    pub stopped_originally_running: Vec<String>,
    pub stopped_originally_stopped: Vec<String>,
    pub skipped_notes: Vec<String>,
    pub errors: Vec<String>,
}

impl ResurgentRecheckReport {
    pub fn is_empty(&self) -> bool {
        self.stopped_originally_running.is_empty()
            && self.stopped_originally_stopped.is_empty()
            && self.skipped_notes.is_empty()
            && self.errors.is_empty()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ServiceRestoreReport {
    pub restarted: Vec<String>,
    pub already_running: Vec<String>,
    pub skipped_by_policy: Vec<String>,
    pub skipped_unavailable: Vec<String>,
    pub errors: Vec<String>,
}

impl ServiceRestoreReport {
    pub fn format_log_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.restarted.is_empty() {
            lines.push(format!(
                "✓ [服务恢复] 已按依赖顺序恢复临时停止的版本目录服务: {}",
                self.restarted.join(" → ")
            ));
        }
        if !self.already_running.is_empty() {
            lines.push(format!(
                "• [服务恢复] 以下服务复查已处于运行状态，无需重复启动: {}",
                self.already_running.join(", ")
            ));
        }
        if !self.skipped_by_policy.is_empty() {
            lines.push(format!(
                "• [服务恢复] 已按配置保持停用/移除（未复活）: {}",
                self.skipped_by_policy.join(", ")
            ));
        }
        if !self.skipped_unavailable.is_empty() {
            lines.push(format!(
                "• [服务恢复] 以下服务不可核实、路径变更或不可启动，已跳过未启动: {}",
                self.skipped_unavailable.join(", ")
            ));
        }
        for err in &self.errors {
            lines.push(format!("⚠ [服务恢复失败] {err}"));
        }
        lines
    }
}

pub(crate) trait SubtreeServiceControl {
    fn discover_services_in_dir(&self, canon_dir: &Path) -> Result<Vec<DiscoveredSubtreeService>>;
    fn stop_service_verified(
        &self,
        name: &str,
        canon_dir: &Path,
        expected_canon_binary: &Path,
    ) -> Result<ServiceStopOutcome>;
    fn start_service_verified(
        &self,
        name: &str,
        canon_dir: &Path,
        expected_canon_binary: &Path,
    ) -> Result<ServiceStartOutcome>;
}

/// 进程应用期间的临时服务挂起句柄（包含 Drop 兜底，但调用方应在成功/失败路径显式调用 `restore_real` 以收集完整日志）。
pub struct SubtreeServiceSuspension {
    canon_dir: PathBuf,
    /// 所有在当前版本目录内已识别的 SCM 服务（含原本已停、本次已停与受保护未停服），
    /// 其映像路径均纳入进程强杀排除集，绝不当作普通子进程直接强杀。
    known_services: BTreeMap<String, KnownSubtreeService>,
    /// 本轮负恢复义务的服务（仅限原 RUNNING、可重启且本次确实向 SCM 发出并被接受 STOP 的服务）。
    suspended: Vec<SuspendedService>,
    already_stopped: Vec<String>,
    stop_errors: Vec<String>,
    skipped_external_dependents: Vec<String>,
    protected_unstopped: Vec<ProtectedUnstoppedService>,
    restored: bool,
}

impl SubtreeServiceSuspension {
    pub fn empty(canon_dir: PathBuf) -> Self {
        Self {
            canon_dir,
            known_services: BTreeMap::new(),
            suspended: Vec::new(),
            already_stopped: Vec::new(),
            stop_errors: Vec::new(),
            skipped_external_dependents: Vec::new(),
            protected_unstopped: Vec::new(),
            restored: true,
        }
    }

    pub fn suspended_names(&self) -> Vec<String> {
        self.suspended.iter().map(|s| s.name.clone()).collect()
    }

    pub fn confirmed_stopped_names(&self) -> Vec<String> {
        self.suspended
            .iter()
            .filter(|s| !s.uncertain_stop)
            .map(|s| s.name.clone())
            .collect()
    }

    pub fn uncertain_stop_names(&self) -> Vec<String> {
        self.suspended
            .iter()
            .filter(|s| s.uncertain_stop)
            .map(|s| s.name.clone())
            .collect()
    }

    pub fn already_stopped_names(&self) -> &[String] {
        &self.already_stopped
    }

    pub fn stop_errors(&self) -> &[String] {
        &self.stop_errors
    }

    pub fn skipped_external_dependents(&self) -> &[String] {
        &self.skipped_external_dependents
    }

    pub fn protected_unstopped_services(&self) -> &[ProtectedUnstoppedService] {
        &self.protected_unstopped
    }

    pub fn has_known_services(&self) -> bool {
        !self.known_services.is_empty()
    }

    /// 构造传给 `process::terminate_all_in_dir_excluding` 与 OSD B2 二次结束的保护排除集：
    /// 1. 所有受保护未停服服务（外部依赖、依赖查询失败、非 RUNNING/已禁用、路径漂移、SCM 停服失败/未决）禁止直接强杀；
    /// 2. 所有已识别的目录内 SCM 服务映像（含原已停或本次已停服务，如 `handoff_service` -> `handoff_svc.exe`）
    ///    均禁止作为普通子进程直接强杀，若停服快照后再次拉起须交由 SCM 有限复核停止。
    pub fn process_kill_exclusions(&self) -> process::TerminateExclusions {
        let mut excl = process::TerminateExclusions::default();
        let mut protected_keys = BTreeSet::new();
        for svc in &self.protected_unstopped {
            protected_keys.insert(svc.name.to_ascii_lowercase());
            if let Some(pid) = svc.service_pid.filter(|&p| p > 4) {
                excl.excluded_pids.insert(pid);
            }
            excl.excluded_canon_binaries.push((
                svc.binary_path.clone(),
                format!(
                    "受保护未停服服务 {}（{}），禁止直接强杀",
                    svc.name, svc.reason
                ),
            ));
        }
        for (key, known) in &self.known_services {
            if protected_keys.contains(key) {
                continue;
            }
            if let Some(pid) = known.service_pid.filter(|&p| p > 4) {
                excl.excluded_pids.insert(pid);
            }
            excl.excluded_canon_binaries.push((
                known.binary_path.clone(),
                format!(
                    "已识别 SCM 服务 {} 映像，禁止作为普通子进程直接强杀（交由 SCM 复核停止）",
                    known.name
                ),
            ));
        }
        excl
    }

    /// 返回被临时停止且原本处于 `RUNNING` 态的服务名（小写集合），供 `services::apply` / `background_opt::apply`
    /// 保留真实的 `was_running = true` 恢复记录。
    pub fn originally_running_names(&self) -> BTreeSet<String> {
        self.suspended
            .iter()
            .filter(|s| s.was_running)
            .map(|s| s.name.to_ascii_lowercase())
            .collect()
    }

    pub fn has_pending_restore(&self) -> bool {
        !self.restored && !self.suspended.is_empty()
    }

    fn push_protected_unique(&mut self, item: ProtectedUnstoppedService) {
        if let Some(existing) = self
            .protected_unstopped
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&item.name))
        {
            if item.service_pid.is_some() {
                existing.service_pid = item.service_pid;
            }
            existing.reason = item.reason;
        } else {
            self.protected_unstopped.push(item);
        }
    }

    fn upsert_known_service(&mut self, svc: &DiscoveredSubtreeService) {
        let key = svc.name.to_ascii_lowercase();
        self.known_services.insert(
            key,
            KnownSubtreeService {
                name: svc.name.clone(),
                binary_path: svc.binary_path.clone(),
                service_pid: svc.service_pid.filter(|&p| p > 4),
            },
        );
    }

    /// 在停服快照后若检测到目录内已识别 SCM 服务（例如原本已停或本次已停的 `handoff_service`）
    /// 再次启动，走 SCM 有限复核停止，绝不将其当作普通子进程强杀。
    /// - 原本已停的服务经 SCM 再次停止后不增加恢复义务（避免完成后误拉起），并明确记录报告；
    /// - 原本运行的服务保留唯一恢复义务（若出现停服未决则置 `uncertain_stop = true` 并保护进程）。
    pub fn recheck_and_stop_resurgent(&mut self) -> Result<ResurgentRecheckReport> {
        self.recheck_and_stop_resurgent_with(&RealSubtreeServiceControl)
    }

    pub(crate) fn recheck_and_stop_resurgent_with(
        &mut self,
        control: &dyn SubtreeServiceControl,
    ) -> Result<ResurgentRecheckReport> {
        let mut report = ResurgentRecheckReport::default();
        let discovered = control.discover_services_in_dir(&self.canon_dir)?;
        for svc in &discovered {
            if !is_external_excluded_service(&svc.name)
                && path_is_strictly_under_ci(&svc.binary_path, &self.canon_dir)
            {
                self.upsert_known_service(svc);
            }
        }

        let protected_keys: BTreeSet<String> = self
            .protected_unstopped
            .iter()
            .map(|p| p.name.to_ascii_lowercase())
            .collect();
        let active_candidates: Vec<DiscoveredSubtreeService> = discovered
            .into_iter()
            .filter(|s| {
                !is_external_excluded_service(&s.name)
                    && path_is_strictly_under_ci(&s.binary_path, &self.canon_dir)
                    && s.state.is_active()
                    && !protected_keys.contains(&s.name.to_ascii_lowercase())
            })
            .collect();

        if active_candidates.is_empty() {
            return Ok(report);
        }

        let (ordered, _stopped, skipped, newly_protected) = plan_stop_order(&active_candidates);
        for note in skipped {
            if !self.skipped_external_dependents.contains(&note) {
                self.skipped_external_dependents.push(note.clone());
            }
            report.skipped_notes.push(note);
        }
        for prot in newly_protected {
            self.push_protected_unique(prot);
        }

        let mut failed_or_skipped_keys: BTreeSet<String> = self
            .protected_unstopped
            .iter()
            .map(|p| p.name.to_ascii_lowercase())
            .collect();

        for svc in ordered {
            let key = svc.name.to_ascii_lowercase();
            let blocked_deps: Vec<String> = svc
                .active_dependents
                .iter()
                .filter(|dep| failed_or_skipped_keys.contains(&dep.to_ascii_lowercase()))
                .cloned()
                .collect();
            if !blocked_deps.is_empty() {
                let reason = format!(
                    "复核停服时其活动依赖方未能停止（{}）",
                    blocked_deps.join(", ")
                );
                let note = format!(
                    "复核跳过服务 {}（{reason}），已保护其进程不被强杀",
                    svc.name
                );
                self.skipped_external_dependents.push(note.clone());
                report.skipped_notes.push(note);
                self.push_protected_unique(ProtectedUnstoppedService {
                    name: svc.name,
                    binary_path: svc.binary_path,
                    service_pid: svc.service_pid,
                    reason,
                });
                failed_or_skipped_keys.insert(key);
                continue;
            }

            let was_orig_running = self
                .suspended
                .iter()
                .any(|s| s.name.eq_ignore_ascii_case(&svc.name));

            match control.stop_service_verified(&svc.name, &self.canon_dir, &svc.binary_path) {
                Ok(ServiceStopOutcome::Stopped { .. }) => {
                    if let Some(existing) = self
                        .suspended
                        .iter_mut()
                        .find(|s| s.name.eq_ignore_ascii_case(&svc.name))
                    {
                        existing.uncertain_stop = false;
                        report.stopped_originally_running.push(svc.name);
                    } else {
                        // 原已停（或执行期间首次拉起）的服务绝不伪造恢复义务，完成后不启动。
                        report.stopped_originally_stopped.push(svc.name);
                    }
                }
                Ok(ServiceStopOutcome::StopAcceptedUncertain { reason, .. }) => {
                    let err_msg = format!("复核临时停止服务 {} 状态未决: {reason}", svc.name);
                    self.stop_errors.push(err_msg.clone());
                    report.errors.push(err_msg);
                    if let Some(existing) = self
                        .suspended
                        .iter_mut()
                        .find(|s| s.name.eq_ignore_ascii_case(&svc.name))
                    {
                        existing.uncertain_stop = true;
                        self.restored = false;
                    }
                    self.push_protected_unique(ProtectedUnstoppedService {
                        name: svc.name,
                        binary_path: svc.binary_path,
                        service_pid: svc.service_pid,
                        reason: format!(
                            "复核 STOP 已接受但未确认停止（{}，{reason}）",
                            if was_orig_running {
                                "保留待恢复义务"
                            } else {
                                "原已停不误拉起"
                            }
                        ),
                    });
                    failed_or_skipped_keys.insert(key);
                }
                Ok(ServiceStopOutcome::Skipped {
                    reason,
                    protect_process,
                }) => {
                    let note = format!("复核跳过服务 {}：{reason}", svc.name);
                    self.skipped_external_dependents.push(note.clone());
                    report.skipped_notes.push(note);
                    if protect_process {
                        self.push_protected_unique(ProtectedUnstoppedService {
                            name: svc.name,
                            binary_path: svc.binary_path,
                            service_pid: svc.service_pid,
                            reason,
                        });
                        failed_or_skipped_keys.insert(key);
                    }
                }
                Ok(ServiceStopOutcome::StopRejected { reason }) => {
                    let err_msg = format!("复核停止服务 {} 被 SCM 拒绝: {reason}", svc.name);
                    self.stop_errors.push(err_msg.clone());
                    report.errors.push(err_msg);
                    self.push_protected_unique(ProtectedUnstoppedService {
                        name: svc.name,
                        binary_path: svc.binary_path,
                        service_pid: svc.service_pid,
                        reason,
                    });
                    failed_or_skipped_keys.insert(key);
                }
                Err(err) => {
                    let err_msg = format!("复核停止服务 {} 失败: {err:#}", svc.name);
                    self.stop_errors.push(err_msg.clone());
                    report.errors.push(err_msg);
                    self.push_protected_unique(ProtectedUnstoppedService {
                        name: svc.name,
                        binary_path: svc.binary_path,
                        service_pid: svc.service_pid,
                        reason: format!("复核 SCM 停服异常: {err:#}"),
                    });
                    failed_or_skipped_keys.insert(key);
                }
            }
        }

        Ok(report)
    }

    /// 按逆序恢复临时停止的服务（同句柄复核路径、无重解析点与状态；绝不启动原来已停的服务，绝不复活按配置禁用/移除项）。
    pub(crate) fn restore_with_control(
        mut self,
        control: &dyn SubtreeServiceControl,
        policy_disabled_or_deleted: &BTreeSet<String>,
    ) -> ServiceRestoreReport {
        self.restored = true;
        restore_suspended_list(
            &self.canon_dir,
            &self.suspended,
            control,
            policy_disabled_or_deleted,
        )
    }

    /// 使用真实 SCM 恢复服务，并自动读取最新 `service_prune_state.json` 与 `background_opt_state.json`
    /// 以确保按配置禁用/移除的服务绝不被复活。
    pub fn restore_real(self, version_dir: &Path) -> ServiceRestoreReport {
        let policy_blocked = collect_policy_disabled_or_deleted_services(version_dir);
        self.restore_with_control(&RealSubtreeServiceControl, &policy_blocked)
    }
}

impl Drop for SubtreeServiceSuspension {
    fn drop(&mut self) {
        if !self.restored && !self.suspended.is_empty() {
            self.restored = true;
            let policy_blocked = collect_policy_disabled_or_deleted_services(&self.canon_dir);
            let _ = restore_suspended_list(
                &self.canon_dir,
                &self.suspended,
                &RealSubtreeServiceControl,
                &policy_blocked,
            );
        }
    }
}

pub(crate) fn collect_policy_disabled_or_deleted_services(version_dir: &Path) -> BTreeSet<String> {
    let mut blocked = BTreeSet::new();
    if let Ok(Some(st)) = crate::patches::services::load_state_checked(version_dir) {
        for svc in st
            .disabled_services
            .keys()
            .chain(st.deleted_services.iter())
            .chain(st.awaiting_reboot.iter())
        {
            blocked.insert(svc.to_ascii_lowercase());
        }
    }
    if let Ok(Some(opt)) = crate::patches::background_opt::load_state_checked(version_dir) {
        for svc in opt.disabled_services.keys() {
            blocked.insert(svc.to_ascii_lowercase());
        }
    }
    blocked
}

fn restore_suspended_list(
    canon_dir: &Path,
    suspended: &[SuspendedService],
    control: &dyn SubtreeServiceControl,
    policy_disabled_or_deleted: &BTreeSet<String>,
) -> ServiceRestoreReport {
    let mut report = ServiceRestoreReport::default();
    // 严格逆序启动：先启动被依赖服务，再启动依赖它的上层服务。
    for svc in suspended.iter().rev() {
        if !svc.was_running {
            continue;
        }
        let lower = svc.name.to_ascii_lowercase();
        if policy_disabled_or_deleted.contains(&lower) {
            report.skipped_by_policy.push(svc.name.clone());
            continue;
        }
        let label = if svc.uncertain_stop {
            format!("{} (原停服状态未决)", svc.name)
        } else {
            svc.name.clone()
        };
        match control.start_service_verified(&svc.name, canon_dir, &svc.binary_path) {
            Ok(ServiceStartOutcome::Started) => report.restarted.push(label),
            Ok(ServiceStartOutcome::AlreadyRunning) => report.already_running.push(label),
            Ok(ServiceStartOutcome::SkippedByPolicy(detail)) => {
                report.skipped_by_policy.push(detail)
            }
            Ok(ServiceStartOutcome::SkippedUnavailable(detail)) => {
                report.skipped_unavailable.push(detail)
            }
            Err(err) => report
                .errors
                .push(format!("恢复启动服务 {label} 失败: {err:#}")),
        }
    }
    report
}

/// 计算活动服务的依赖停止顺序：
/// - 仅 `ServiceLiveState::Running` 且非 `disabled`、非 `DeleteFlag=1`、依赖查询正常且无目录外活动依赖方的服务可纳入停止队列；
/// - 原已停（`Stopped`）记入 `already_stopped`（绝不记恢复义务）；
/// - `PAUSED`、`STOP_PENDING`、`START_PENDING`、`disabled`、待删、依赖查询失败或存在未停/目录外活动依赖方的服务
///   均跳过停止并记入 `protected_unstopped`，绝不误拉起，也绝不被后续进程全扫强杀。
pub(crate) fn plan_stop_order(
    discovered: &[DiscoveredSubtreeService],
) -> (
    Vec<DiscoveredSubtreeService>,
    Vec<String>,
    Vec<String>,
    Vec<ProtectedUnstoppedService>,
) {
    let mut already_stopped = Vec::new();
    let mut skipped_external_dependents = Vec::new();
    let mut protected_unstopped = Vec::new();

    let mut active_map: BTreeMap<String, DiscoveredSubtreeService> = BTreeMap::new();
    for svc in discovered {
        if is_external_excluded_service(&svc.name) {
            continue;
        }
        if svc.delete_flag {
            let reason = "DeleteFlag=1，已处于待删状态".to_string();
            skipped_external_dependents.push(format!("跳过服务 {}（{reason}）", svc.name));
            if svc.state.is_active() {
                protected_unstopped.push(ProtectedUnstoppedService {
                    name: svc.name.clone(),
                    binary_path: svc.binary_path.clone(),
                    service_pid: svc.service_pid,
                    reason,
                });
            }
            continue;
        }
        if svc.state == ServiceLiveState::Stopped {
            already_stopped.push(svc.name.clone());
            continue;
        }
        if svc.state != ServiceLiveState::Running {
            let reason = format!(
                "当前状态为 {:?}（非 RUNNING），跳过临时停止且不记录恢复义务",
                svc.state
            );
            skipped_external_dependents.push(format!("跳过服务 {}（{reason}）", svc.name));
            protected_unstopped.push(ProtectedUnstoppedService {
                name: svc.name.clone(),
                binary_path: svc.binary_path.clone(),
                service_pid: svc.service_pid,
                reason,
            });
            continue;
        }
        if svc.start_mode.eq_ignore_ascii_case("disabled") {
            let reason = "启动类型为 disabled（无法由 SCM 重新启动），跳过临时停止".to_string();
            skipped_external_dependents.push(format!("跳过服务 {}（{reason}）", svc.name));
            protected_unstopped.push(ProtectedUnstoppedService {
                name: svc.name.clone(),
                binary_path: svc.binary_path.clone(),
                service_pid: svc.service_pid,
                reason,
            });
            continue;
        }
        if let Some(ref dep_err) = svc.dependents_query_error {
            let reason = format!("无法核实活动依赖方（{dep_err}），拒绝按无外部依赖放行");
            skipped_external_dependents.push(format!("服务 {} {reason}，已跳过临时停止", svc.name));
            protected_unstopped.push(ProtectedUnstoppedService {
                name: svc.name.clone(),
                binary_path: svc.binary_path.clone(),
                service_pid: svc.service_pid,
                reason,
            });
            continue;
        }
        active_map.insert(svc.name.to_ascii_lowercase(), svc.clone());
    }

    // 迭代传播过滤存在目录外活动依赖方（或依赖某已跳过服务）的活动服务：
    // 绝不触碰外部服务，也不得在依赖方被跳过时强停或强杀被依赖服务。
    loop {
        let mut newly_blocked: Vec<(String, String)> = Vec::new();
        for (key, svc) in &active_map {
            let external_deps: Vec<String> = svc
                .active_dependents
                .iter()
                .filter(|dep| !active_map.contains_key(&dep.to_ascii_lowercase()))
                .cloned()
                .collect();
            if !external_deps.is_empty() {
                newly_blocked.push((
                    key.clone(),
                    format!(
                        "存在未停止/目录外活动依赖方（{}）",
                        external_deps.join(", ")
                    ),
                ));
            }
        }
        if newly_blocked.is_empty() {
            break;
        }
        for (key, reason) in newly_blocked {
            if let Some(svc) = active_map.remove(&key) {
                skipped_external_dependents.push(format!(
                    "服务 {} {reason}，为避免触碰外部服务已跳过临时停止（且后续进程全扫不会强杀其服务进程）",
                    svc.name
                ));
                protected_unstopped.push(ProtectedUnstoppedService {
                    name: svc.name,
                    binary_path: svc.binary_path,
                    service_pid: svc.service_pid,
                    reason,
                });
            }
        }
    }

    // 构建有向边：dependent -> dependency（dependent 必须先于 dependency 停止）。
    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    for key in active_map.keys() {
        edges.insert(key.clone(), BTreeSet::new());
        in_degree.insert(key.clone(), 0);
    }
    for (key, svc) in &active_map {
        for dep in &svc.dependencies {
            let dep_key = dep.to_ascii_lowercase();
            if dep_key != *key
                && active_map.contains_key(&dep_key)
                && edges.get_mut(key).unwrap().insert(dep_key.clone())
            {
                *in_degree.get_mut(&dep_key).unwrap() += 1;
            }
        }
        for dependent in &svc.active_dependents {
            let d_key = dependent.to_ascii_lowercase();
            if d_key != *key
                && active_map.contains_key(&d_key)
                && edges.get_mut(&d_key).unwrap().insert(key.clone())
            {
                *in_degree.get_mut(key).unwrap() += 1;
            }
        }
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter_map(|(k, &deg)| (deg == 0).then_some(k.clone()))
        .collect();
    let mut ordered_keys = Vec::with_capacity(active_map.len());

    while let Some(next) = ready.pop_first() {
        ordered_keys.push(next.clone());
        if let Some(targets) = edges.get(&next) {
            for target in targets {
                if let Some(deg) = in_degree.get_mut(target) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(target.clone());
                    }
                }
            }
        }
    }
    // 兜底防环：若有环状声明，按字典序补齐未入队项，绝不静默丢失。
    if ordered_keys.len() < active_map.len() {
        for key in active_map.keys() {
            if !ordered_keys.contains(key) {
                ordered_keys.push(key.clone());
            }
        }
    }

    let ordered = ordered_keys
        .into_iter()
        .filter_map(|k| active_map.remove(&k))
        .collect();
    already_stopped.sort();
    (
        ordered,
        already_stopped,
        skipped_external_dependents,
        protected_unstopped,
    )
}

/// 只读列出可执行路径位于当前版本目录内且当前处于活动状态的 Windows 服务名（排序去重）。
pub fn list_running_services_in_dir(version_dir: &Path) -> Result<Vec<String>> {
    list_running_services_in_dir_with(version_dir, &RealSubtreeServiceControl)
}

pub(crate) fn list_running_services_in_dir_with(
    version_dir: &Path,
    control: &dyn SubtreeServiceControl,
) -> Result<Vec<String>> {
    process::check_path_no_reparse_dir(version_dir)?;
    let canon_dir = fs::canonicalize(version_dir)
        .with_context(|| format!("规范化版本目录失败: {}", version_dir.display()))?;
    let discovered = control.discover_services_in_dir(&canon_dir)?;
    let mut running: Vec<String> = discovered
        .into_iter()
        .filter(|s| !is_external_excluded_service(&s.name) && s.state.is_active())
        .map(|s| s.name)
        .collect();
    running.sort();
    running.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    Ok(running)
}

/// 临时停止当前版本目录子树内正在运行的匹配 Windows 服务（按依赖顺序、同句柄复核路径/状态，不改动启动类型，不碰外部服务）。
pub fn suspend_subtree_services(version_dir: &Path) -> Result<SubtreeServiceSuspension> {
    suspend_subtree_services_with(version_dir, &RealSubtreeServiceControl)
}

pub(crate) fn suspend_subtree_services_with(
    version_dir: &Path,
    control: &dyn SubtreeServiceControl,
) -> Result<SubtreeServiceSuspension> {
    process::check_path_no_reparse_dir(version_dir)?;
    let canon_dir = fs::canonicalize(version_dir)
        .with_context(|| format!("规范化版本目录失败: {}", version_dir.display()))?;
    let discovered = control.discover_services_in_dir(&canon_dir)?;

    let mut known_services = BTreeMap::new();
    for svc in &discovered {
        if !is_external_excluded_service(&svc.name)
            && path_is_strictly_under_ci(&svc.binary_path, &canon_dir)
        {
            known_services.insert(
                svc.name.to_ascii_lowercase(),
                KnownSubtreeService {
                    name: svc.name.clone(),
                    binary_path: svc.binary_path.clone(),
                    service_pid: svc.service_pid.filter(|&p| p > 4),
                },
            );
        }
    }

    let (ordered, already_stopped, mut skipped_external_dependents, mut protected_unstopped) =
        plan_stop_order(&discovered);

    let mut suspended = Vec::new();
    let mut stop_errors = Vec::new();
    let mut failed_or_skipped_keys: BTreeSet<String> = protected_unstopped
        .iter()
        .map(|p| p.name.to_ascii_lowercase())
        .collect();

    for svc in ordered {
        let key = svc.name.to_ascii_lowercase();
        // 二次防呆：绝不停止未通过目录路径校验或被排除的外部服务。
        if is_external_excluded_service(&svc.name)
            || !path_is_strictly_under_ci(&svc.binary_path, &canon_dir)
        {
            continue;
        }
        // 若同目录内有活动依赖方在本轮未能停止，则跳过停止被依赖服务并保护其进程。
        let blocked_deps: Vec<String> = svc
            .active_dependents
            .iter()
            .filter(|dep| failed_or_skipped_keys.contains(&dep.to_ascii_lowercase()))
            .cloned()
            .collect();
        if !blocked_deps.is_empty() {
            let reason = format!("其活动依赖方在本轮未能停止（{}）", blocked_deps.join(", "));
            skipped_external_dependents.push(format!(
                "跳过停止服务 {}（{reason}），已保护其进程不被强杀",
                svc.name
            ));
            protected_unstopped.push(ProtectedUnstoppedService {
                name: svc.name,
                binary_path: svc.binary_path,
                service_pid: svc.service_pid,
                reason,
            });
            failed_or_skipped_keys.insert(key);
            continue;
        }

        match control.stop_service_verified(&svc.name, &canon_dir, &svc.binary_path) {
            Ok(ServiceStopOutcome::Stopped { orig_start_mode }) => {
                suspended.push(SuspendedService {
                    name: svc.name,
                    binary_path: svc.binary_path,
                    orig_start_mode,
                    was_running: true,
                    uncertain_stop: false,
                });
            }
            Ok(ServiceStopOutcome::StopAcceptedUncertain {
                orig_start_mode,
                reason,
            }) => {
                let err_msg = format!("临时停止服务 {} 状态未决: {reason}", svc.name);
                stop_errors.push(err_msg);
                // STOP 已接受但等待超时或状态查询失败：保留待恢复义务，同时保护进程不强杀。
                suspended.push(SuspendedService {
                    name: svc.name.clone(),
                    binary_path: svc.binary_path.clone(),
                    orig_start_mode,
                    was_running: true,
                    uncertain_stop: true,
                });
                protected_unstopped.push(ProtectedUnstoppedService {
                    name: svc.name,
                    binary_path: svc.binary_path,
                    service_pid: svc.service_pid,
                    reason: format!("STOP 已被 SCM 接受但未确认停止（保留待恢复义务）：{reason}"),
                });
                failed_or_skipped_keys.insert(key);
            }
            Ok(ServiceStopOutcome::Skipped {
                reason,
                protect_process,
            }) => {
                skipped_external_dependents.push(format!("跳过服务 {}：{reason}", svc.name));
                if protect_process {
                    protected_unstopped.push(ProtectedUnstoppedService {
                        name: svc.name,
                        binary_path: svc.binary_path,
                        service_pid: svc.service_pid,
                        reason,
                    });
                    failed_or_skipped_keys.insert(key);
                }
            }
            Ok(ServiceStopOutcome::StopRejected { reason }) => {
                stop_errors.push(format!("临时停止服务 {} 被 SCM 拒绝: {reason}", svc.name));
                protected_unstopped.push(ProtectedUnstoppedService {
                    name: svc.name,
                    binary_path: svc.binary_path,
                    service_pid: svc.service_pid,
                    reason: format!("SCM 停服被拒绝，禁止强杀服务进程（{reason}）"),
                });
                failed_or_skipped_keys.insert(key);
            }
            Err(err) => {
                let err_msg = format!("临时停止服务 {} 失败: {err:#}", svc.name);
                stop_errors.push(err_msg);
                protected_unstopped.push(ProtectedUnstoppedService {
                    name: svc.name,
                    binary_path: svc.binary_path,
                    service_pid: svc.service_pid,
                    reason: format!("SCM 停服失败，禁止强杀服务进程（{err:#}）"),
                });
                failed_or_skipped_keys.insert(key);
            }
        }
    }

    let restored = suspended.is_empty();
    Ok(SubtreeServiceSuspension {
        canon_dir,
        known_services,
        suspended,
        already_stopped,
        stop_errors,
        skipped_external_dependents,
        protected_unstopped,
        restored,
    })
}

pub(crate) struct RealSubtreeServiceControl;

#[cfg(windows)]
mod win32_scm {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_ENUMERATE_DEPENDENTS: u32 = 0x0008;
    const SERVICE_START: u32 = 0x0010;
    const SERVICE_STOP: u32 = 0x0020;

    const SC_ENUM_PROCESS_INFO: u32 = 0;
    const SC_STATUS_PROCESS_INFO: u32 = 0;
    const SERVICE_WIN32: u32 = 0x0000_0030;
    const SERVICE_ACTIVE: u32 = 0x0000_0001;
    const SERVICE_STATE_ALL: u32 = 0x0000_0003;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;

    const ERROR_MORE_DATA: u32 = 234;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
    const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
    const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
    const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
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
    #[derive(Clone, Copy, Default)]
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
    #[derive(Clone, Copy)]
    struct EnumServiceStatusProcessW {
        lp_service_name: *mut u16,
        lp_display_name: *mut u16,
        service_status_process: ServiceStatusProcess,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EnumServiceStatusW {
        lp_service_name: *mut u16,
        lp_display_name: *mut u16,
        service_status: ServiceStatus,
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
        fn EnumServicesStatusExW(
            h_sc_manager: *mut c_void,
            info_level: u32,
            dw_service_type: u32,
            dw_service_state: u32,
            lp_services: *mut u8,
            cb_buf_size: u32,
            pcb_bytes_needed: *mut u32,
            lp_services_returned: *mut u32,
            lp_resume_handle: *mut u32,
            psz_group_name: *const u16,
        ) -> i32;
        fn EnumDependentServicesW(
            h_service: *mut c_void,
            dw_service_state: u32,
            lp_services: *mut EnumServiceStatusW,
            cb_buf_size: u32,
            pcb_bytes_needed: *mut u32,
            lp_services_returned: *mut u32,
        ) -> i32;
        fn QueryServiceConfigW(
            h_service: *mut c_void,
            lp_service_config: *mut u8,
            cb_buf_size: u32,
            pcb_bytes_needed: *mut u32,
        ) -> i32;
        fn QueryServiceStatusEx(
            h_service: *mut c_void,
            info_level: u32,
            lp_buffer: *mut u8,
            cb_buf_size: u32,
            pcb_bytes_needed: *mut u32,
        ) -> i32;
        fn ControlService(
            h_service: *mut c_void,
            dw_control: u32,
            lp_service_status: *mut ServiceStatus,
        ) -> i32;
        fn StartServiceW(
            h_service: *mut c_void,
            dw_num_service_args: u32,
            lp_service_arg_vectors: *const *const u16,
        ) -> i32;
        fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
    }

    struct ScHandle(*mut c_void);
    impl Drop for ScHandle {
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

    fn read_wide_cstr(ptr_u16: *const u16) -> Option<String> {
        if ptr_u16.is_null() {
            return None;
        }
        let mut len = 0usize;
        unsafe {
            while len < 4096 && *ptr_u16.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                ptr_u16, len,
            )))
        }
    }

    fn map_state(dw: u32) -> ServiceLiveState {
        match dw {
            1 => ServiceLiveState::Stopped,
            2 => ServiceLiveState::StartPending,
            3 => ServiceLiveState::StopPending,
            4 => ServiceLiveState::Running,
            5..=7 => ServiceLiveState::Paused,
            other => ServiceLiveState::Other(other),
        }
    }

    struct RegMeta {
        start_mode: String,
        delete_flag: bool,
        image_path: Option<String>,
        service_type: Option<u32>,
        dependencies: Vec<String>,
    }

    fn read_reg_meta(name: &str) -> Option<RegMeta> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let key = hklm
            .open_subkey_with_flags(
                format!(r"SYSTEM\CurrentControlSet\Services\{name}"),
                KEY_READ,
            )
            .ok()?;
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
        let image_path = key.get_value::<String, _>("ImagePath").ok();
        let service_type = key.get_value::<u32, _>("Type").ok();
        let dependencies = key
            .get_value::<Vec<String>, _>("DependOnService")
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Some(RegMeta {
            start_mode,
            delete_flag,
            image_path,
            service_type,
            dependencies,
        })
    }

    fn query_active_dependents_on_handle(
        svc_handle: *mut c_void,
        name: &str,
    ) -> Result<Vec<String>> {
        let mut needed = 0u32;
        let mut returned = 0u32;
        let first = unsafe {
            EnumDependentServicesW(
                svc_handle,
                SERVICE_ACTIVE,
                ptr::null_mut(),
                0,
                &mut needed,
                &mut returned,
            )
        };
        if first != 0 {
            return Ok(Vec::new());
        }
        let code = unsafe { GetLastError() };
        if code != ERROR_MORE_DATA || needed == 0 {
            bail!("枚举服务 {name} 活动依赖方失败 (Win32 error {code})");
        }
        let mut cap = needed as usize;
        for _ in 0..4 {
            let u64_len = cap.div_ceil(size_of::<u64>()).max(1);
            let mut buf = vec![0u64; u64_len];
            let byte_len =
                u32::try_from(buf.len() * size_of::<u64>()).context("活动依赖方缓冲区大小溢出")?;
            needed = 0;
            returned = 0;
            let ok = unsafe {
                EnumDependentServicesW(
                    svc_handle,
                    SERVICE_ACTIVE,
                    buf.as_mut_ptr().cast::<EnumServiceStatusW>(),
                    byte_len,
                    &mut needed,
                    &mut returned,
                )
            };
            if ok != 0 {
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().cast::<EnumServiceStatusW>(),
                        returned as usize,
                    )
                };
                let mut out = Vec::new();
                for item in slice {
                    if let Some(dep_name) = read_wide_cstr(item.lp_service_name)
                        && !dep_name.is_empty()
                        && !dep_name.eq_ignore_ascii_case(name)
                    {
                        out.push(dep_name);
                    }
                }
                out.sort();
                out.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
                return Ok(out);
            }
            let err_code = unsafe { GetLastError() };
            if err_code == ERROR_MORE_DATA && (needed as usize) > cap {
                cap = needed as usize;
                continue;
            }
            bail!("读取服务 {name} 活动依赖方失败 (Win32 error {err_code})");
        }
        bail!("多次重试仍无法读取服务 {name} 活动依赖方")
    }

    fn query_active_dependents(scm: *mut c_void, name: &str) -> Result<Vec<String>> {
        let wide = to_wide_null(name);
        let svc = unsafe { OpenServiceW(scm, wide.as_ptr(), SERVICE_ENUMERATE_DEPENDENTS) };
        if svc.is_null() {
            let err = std::io::Error::last_os_error();
            bail!("打开服务 {name} 查询活动依赖方失败: {err}");
        }
        let svc = ScHandle(svc);
        query_active_dependents_on_handle(svc.0, name)
    }

    struct ScmConfigSnapshot {
        service_type: u32,
        start_mode: String,
        raw_binary_path: Option<String>,
    }

    enum ConfigQueryOnHandle {
        Ok(ScmConfigSnapshot),
        MarkedForDelete,
        Failed(String),
    }

    /// 在已打开的同一 SCM 服务句柄上调用 `QueryServiceConfigW`，绝不重新按名打开句柄。
    fn query_config_on_handle(
        svc_handle: *mut c_void,
        reg_start: Option<&str>,
    ) -> ConfigQueryOnHandle {
        let mut needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(svc_handle, ptr::null_mut(), 0, &mut needed) };
        let err = unsafe { GetLastError() };
        if err == ERROR_SERVICE_MARKED_FOR_DELETE {
            return ConfigQueryOnHandle::MarkedForDelete;
        }
        if err != ERROR_INSUFFICIENT_BUFFER || needed == 0 || needed > 65_536 {
            return ConfigQueryOnHandle::Failed(format!(
                "QueryServiceConfigW 探测缓冲区失败 (Win32 error {err})"
            ));
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe { QueryServiceConfigW(svc_handle, buf.as_mut_ptr(), needed, &mut needed) };
        if ok == 0 {
            let err2 = unsafe { GetLastError() };
            if err2 == ERROR_SERVICE_MARKED_FOR_DELETE {
                return ConfigQueryOnHandle::MarkedForDelete;
            }
            return ConfigQueryOnHandle::Failed(format!(
                "QueryServiceConfigW 读取配置失败 (Win32 error {err2})"
            ));
        }
        if buf.len() < size_of::<QueryServiceConfigWStruct>() {
            return ConfigQueryOnHandle::Failed("QueryServiceConfigW 返回缓冲区过短".into());
        }
        let cfg = unsafe { &*buf.as_ptr().cast::<QueryServiceConfigWStruct>() };
        let raw_binary_path = read_wide_cstr(cfg.lp_binary_path_name);
        let start_mode = match cfg.dw_start_type {
            0 => "boot",
            1 => "system",
            2 => {
                if reg_start == Some("delayed-auto") {
                    "delayed-auto"
                } else {
                    "auto"
                }
            }
            3 => "demand",
            4 => "disabled",
            _ => "unknown",
        }
        .to_string();
        ConfigQueryOnHandle::Ok(ScmConfigSnapshot {
            service_type: cfg.dw_service_type,
            start_mode,
            raw_binary_path,
        })
    }

    enum VerifiedHandleIdentity {
        Matched { start_mode: String },
        PendingDelete,
        UnverifiableOrDrifted(String),
    }

    /// 在同一 SCM 服务句柄上严格复核：
    /// 1. 非待删（SCM 1072 / 注册表 `DeleteFlag=1`）；
    /// 2. 仍为 Win32 用户态服务（`SERVICE_WIN32`，拒绝内核驱动）；
    /// 3. `QueryServiceConfigW` 返回的映像可解析、无重解析点、严格位于 `canon_dir` 内且规范路径与 `expected_canon_binary` 严格一致。
    fn verify_service_handle_identity(
        svc_handle: *mut c_void,
        name: &str,
        canon_dir: &Path,
        expected_canon_binary: &Path,
    ) -> VerifiedHandleIdentity {
        let reg = read_reg_meta(name);
        if reg.as_ref().is_some_and(|r| r.delete_flag) {
            return VerifiedHandleIdentity::PendingDelete;
        }
        let cfg =
            match query_config_on_handle(svc_handle, reg.as_ref().map(|r| r.start_mode.as_str())) {
                ConfigQueryOnHandle::Ok(c) => c,
                ConfigQueryOnHandle::MarkedForDelete => {
                    return VerifiedHandleIdentity::PendingDelete;
                }
                ConfigQueryOnHandle::Failed(reason) => {
                    return VerifiedHandleIdentity::UnverifiableOrDrifted(format!(
                        "同一句柄复核服务配置失败：{reason}"
                    ));
                }
            };
        if (cfg.service_type & SERVICE_WIN32) == 0 {
            return VerifiedHandleIdentity::UnverifiableOrDrifted(format!(
                "服务类型非 Win32 (0x{:x})，拒绝操作",
                cfg.service_type
            ));
        }
        let Some(raw_bin) = cfg.raw_binary_path.as_deref() else {
            return VerifiedHandleIdentity::UnverifiableOrDrifted(
                "SCM BinaryPathName 为空，无法核实映像路径".into(),
            );
        };
        let Ok(parsed_exe) = parse_service_image_binary(raw_bin) else {
            return VerifiedHandleIdentity::UnverifiableOrDrifted(
                "SCM BinaryPathName 无法安全解析".into(),
            );
        };
        let Some(live_canon) = verify_path_strictly_in_dir_no_reparse(&parsed_exe, canon_dir)
        else {
            return VerifiedHandleIdentity::UnverifiableOrDrifted(
                "SCM 映像路径已偏离当前版本目录、不存在或存在重解析点".into(),
            );
        };
        if !canon_eq_ci(&live_canon, expected_canon_binary) {
            return VerifiedHandleIdentity::UnverifiableOrDrifted(format!(
                "同名服务映像路径已发生漂移（预期 {}，当前 {}）",
                expected_canon_binary.display(),
                live_canon.display()
            ));
        }
        VerifiedHandleIdentity::Matched {
            start_mode: cfg.start_mode,
        }
    }

    pub(super) fn discover_services_in_dir_os(
        canon_dir: &Path,
    ) -> Result<Vec<DiscoveredSubtreeService>> {
        let scm = unsafe {
            OpenSCManagerW(
                ptr::null(),
                ptr::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            )
        };
        if scm.is_null() {
            let err = std::io::Error::last_os_error();
            bail!("连接 SCM 枚举版本目录内服务失败: {err}");
        }
        let scm = ScHandle(scm);

        let mut bytes_needed = 0u32;
        let mut returned = 0u32;
        let mut resume_handle = 0u32;
        let probe_ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                ptr::null_mut(),
                0,
                &mut bytes_needed,
                &mut returned,
                &mut resume_handle,
                ptr::null(),
            )
        };
        if probe_ok == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_MORE_DATA {
                bail!("EnumServicesStatusExW 探测缓冲区失败 (Win32 error {code})");
            }
        }

        let mut cap = (bytes_needed as usize).max(65_536);
        let mut raw_entries: Vec<(String, ServiceStatusProcess)> = Vec::new();
        let mut enumerated = false;

        for _ in 0..6 {
            let u64_len = cap.div_ceil(size_of::<u64>()).max(1);
            let mut buf = vec![0u64; u64_len];
            let byte_len = u32::try_from(buf.len() * size_of::<u64>())
                .context("SCM 服务枚举缓冲区大小溢出")?;
            bytes_needed = 0;
            returned = 0;
            resume_handle = 0;
            let ok = unsafe {
                EnumServicesStatusExW(
                    scm.0,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    buf.as_mut_ptr().cast::<u8>(),
                    byte_len,
                    &mut bytes_needed,
                    &mut returned,
                    &mut resume_handle,
                    ptr::null(),
                )
            };
            if ok != 0 {
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().cast::<EnumServiceStatusProcessW>(),
                        returned as usize,
                    )
                };
                for entry in slice {
                    if let Some(name) = read_wide_cstr(entry.lp_service_name)
                        && !name.is_empty()
                    {
                        raw_entries.push((name, entry.service_status_process));
                    }
                }
                enumerated = true;
                break;
            }
            let code = unsafe { GetLastError() };
            if code == ERROR_MORE_DATA {
                cap = cap.saturating_add(bytes_needed as usize).max(cap * 2);
                continue;
            }
            bail!("EnumServicesStatusExW 失败 (Win32 error {code})");
        }
        if !enumerated {
            bail!("EnumServicesStatusExW 多次返回 ERROR_MORE_DATA，无法获取完整服务列表");
        }

        let mut matched = Vec::new();
        for (name, ssp) in raw_entries {
            if is_external_excluded_service(&name) {
                continue;
            }
            if (ssp.dw_service_type & SERVICE_WIN32) == 0 {
                continue;
            }
            let reg = read_reg_meta(&name);
            if let Some(ref r) = reg
                && let Some(t) = r.service_type
                && t < 0x10
            {
                continue;
            }
            // 先用注册表 ImagePath 做快速筛选，再从 SCM 权威配置复核真实路径（拒绝无 SCM 配置或重解析点）。
            let reg_image = reg.as_ref().and_then(|r| r.image_path.as_deref());
            if let Some(raw_reg) = reg_image {
                let Some(parsed_reg) = parse_service_image_binary(raw_reg).ok() else {
                    continue;
                };
                if verify_path_strictly_in_dir_no_reparse(&parsed_reg, canon_dir).is_none() {
                    continue;
                }
            }

            let wide = to_wide_null(&name);
            let svc_handle = unsafe { OpenServiceW(scm.0, wide.as_ptr(), SERVICE_QUERY_CONFIG) };
            let (scm_cfg, scm_marked_delete) = if svc_handle.is_null() {
                let code = unsafe { GetLastError() };
                (None, code == ERROR_SERVICE_MARKED_FOR_DELETE)
            } else {
                let guard = ScHandle(svc_handle);
                match query_config_on_handle(guard.0, reg.as_ref().map(|r| r.start_mode.as_str())) {
                    ConfigQueryOnHandle::Ok(c) => (Some(c), false),
                    ConfigQueryOnHandle::MarkedForDelete => (None, true),
                    ConfigQueryOnHandle::Failed(_) => (None, false),
                }
            };

            let effective_raw = scm_cfg
                .as_ref()
                .and_then(|c| c.raw_binary_path.as_deref())
                .or(reg_image);
            let Some(raw_img) = effective_raw else {
                continue;
            };
            let Ok(parsed_exe) = parse_service_image_binary(raw_img) else {
                continue;
            };
            let Some(canon_exe) = verify_path_strictly_in_dir_no_reparse(&parsed_exe, canon_dir)
            else {
                continue;
            };
            if let Some(ref c) = scm_cfg
                && (c.service_type & SERVICE_WIN32) == 0
            {
                continue;
            }

            let state = map_state(ssp.dw_current_state);
            let delete_flag = scm_marked_delete || reg.as_ref().is_some_and(|r| r.delete_flag);
            let start_mode = scm_cfg
                .map(|c| c.start_mode)
                .or_else(|| reg.as_ref().map(|r| r.start_mode.clone()))
                .unwrap_or_else(|| "unknown".to_string());
            let dependencies = reg
                .as_ref()
                .map(|r| r.dependencies.clone())
                .unwrap_or_default();
            let (active_dependents, dependents_query_error) = if state.is_active() && !delete_flag {
                match query_active_dependents(scm.0, &name) {
                    Ok(deps) => (deps, None),
                    Err(err) => (Vec::new(), Some(format!("{err:#}"))),
                }
            } else {
                (Vec::new(), None)
            };

            matched.push(DiscoveredSubtreeService {
                name,
                binary_path: canon_exe,
                service_pid: (ssp.dw_process_id > 4).then_some(ssp.dw_process_id),
                state,
                start_mode,
                delete_flag,
                dependencies,
                active_dependents,
                dependents_query_error,
            });
        }
        matched.sort_by_key(|a| a.name.to_ascii_lowercase());
        Ok(matched)
    }

    fn query_status_on_handle(svc: *mut c_void) -> Result<ServiceLiveState> {
        let mut ssp = ServiceStatusProcess::default();
        let mut needed = 0u32;
        let ok = unsafe {
            QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&mut ssp as *mut ServiceStatusProcess).cast::<u8>(),
                size_of::<ServiceStatusProcess>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            bail!("QueryServiceStatusEx 失败: {err}");
        }
        Ok(map_state(ssp.dw_current_state))
    }

    pub(super) fn stop_service_verified_os(
        name: &str,
        canon_dir: &Path,
        expected_canon_binary: &Path,
    ) -> Result<ServiceStopOutcome> {
        if is_external_excluded_service(name) {
            bail!("安全护栏拦截：禁止临时停止外部核心服务 {name}");
        }
        let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return Err(std::io::Error::last_os_error()).context("打开 SCM 失败");
        }
        let scm = ScHandle(scm);
        let wide = to_wide_null(name);
        let svc = unsafe {
            OpenServiceW(
                scm.0,
                wide.as_ptr(),
                SERVICE_STOP
                    | SERVICE_QUERY_STATUS
                    | SERVICE_QUERY_CONFIG
                    | SERVICE_ENUMERATE_DEPENDENTS,
            )
        };
        if svc.is_null() {
            let code = unsafe { GetLastError() };
            return match code {
                ERROR_SERVICE_DOES_NOT_EXIST => Ok(ServiceStopOutcome::Skipped {
                    reason: "竞态下服务已不存在（1060），未发出停止请求且无恢复义务".into(),
                    protect_process: false,
                }),
                ERROR_SERVICE_MARKED_FOR_DELETE => Ok(ServiceStopOutcome::Skipped {
                    reason: "服务已标记待删（1072），跳过停止并保护进程".into(),
                    protect_process: true,
                }),
                _ => Ok(ServiceStopOutcome::StopRejected {
                    reason: format!(
                        "打开服务 {name} 句柄失败 (Win32 error {code}): {}",
                        std::io::Error::last_os_error()
                    ),
                }),
            };
        }
        let svc = ScHandle(svc);

        // 1. 同一句柄复核服务配置、无重解析点与规范路径严格一致。
        let orig_start_mode =
            match verify_service_handle_identity(svc.0, name, canon_dir, expected_canon_binary) {
                VerifiedHandleIdentity::Matched { start_mode } => start_mode,
                VerifiedHandleIdentity::PendingDelete => {
                    return Ok(ServiceStopOutcome::Skipped {
                    reason:
                        "同一句柄复核发现服务处于待删状态（DeleteFlag=1/1072），跳过停止并保护进程"
                            .into(),
                    protect_process: true,
                });
                }
                VerifiedHandleIdentity::UnverifiableOrDrifted(reason) => {
                    return Ok(ServiceStopOutcome::Skipped {
                        reason,
                        protect_process: true,
                    });
                }
            };
        if orig_start_mode.eq_ignore_ascii_case("disabled") {
            return Ok(ServiceStopOutcome::Skipped {
                reason:
                    "同一句柄复核发现启动类型为 disabled（不可由 SCM 重启），跳过停止并保护进程"
                        .into(),
                protect_process: true,
            });
        }

        // 2. 同一句柄复核是否存在未停止的活动依赖方。
        match query_active_dependents_on_handle(svc.0, name) {
            Ok(deps) if !deps.is_empty() => {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: format!(
                        "同一句柄复核发现仍有活动依赖方（{}），跳过停止并保护进程",
                        deps.join(", ")
                    ),
                    protect_process: true,
                });
            }
            Err(err) => {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: format!("同一句柄复核活动依赖方失败（{err:#}），跳过停止并保护进程"),
                    protect_process: true,
                });
            }
            Ok(_) => {}
        }

        // 3. 同一句柄复核实时状态：仅明确处于 RUNNING 时才发出 STOP；竞态已停不产生恢复义务，
        // PAUSED / STOP_PENDING / START_PENDING 等非 RUNNING 状态均跳过且保护进程。
        let cur = match query_status_on_handle(svc.0) {
            Ok(s) => s,
            Err(err) => {
                return Ok(ServiceStopOutcome::StopRejected {
                    reason: format!("同一句柄查询实时状态失败: {err:#}"),
                });
            }
        };
        match cur {
            ServiceLiveState::Stopped => {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: "竞态下服务已处于 STOPPED，未发出停止请求且无恢复义务".into(),
                    protect_process: false,
                });
            }
            ServiceLiveState::Running => {}
            other => {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: format!(
                        "同一句柄复核当前状态为 {other:?}（非 RUNNING），跳过停止且不记录恢复义务"
                    ),
                    protect_process: true,
                });
            }
        }

        // 4. 在同一已验证句柄上发送 ControlService(STOP)。
        let mut status = ServiceStatus::default();
        let ok = unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_NOT_ACTIVE {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: "发送停止时服务已处于未活动状态（1062），未产生恢复义务".into(),
                    protect_process: false,
                });
            }
            return Ok(ServiceStopOutcome::StopRejected {
                reason: format!(
                    "SCM 拒绝停止服务 {name} (Win32 error {code}): {}",
                    std::io::Error::last_os_error()
                ),
            });
        }

        // 5. STOP 已被 SCM 接受：从此刻起负恢复义务；若等待超时或后续状态查询失败，返回 StopAcceptedUncertain。
        for attempt in 0..80 {
            match query_status_on_handle(svc.0) {
                Ok(ServiceLiveState::Stopped) => {
                    return Ok(ServiceStopOutcome::Stopped { orig_start_mode });
                }
                Ok(_) => {
                    if attempt + 1 < 80 {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
                Err(err) => {
                    return Ok(ServiceStopOutcome::StopAcceptedUncertain {
                        orig_start_mode,
                        reason: format!("SCM 已接受停止请求，但后续状态查询失败: {err:#}"),
                    });
                }
            }
        }
        Ok(ServiceStopOutcome::StopAcceptedUncertain {
            orig_start_mode,
            reason: "SCM 已接受停止请求，但 8 秒内未确认进入 STOPPED 状态".into(),
        })
    }

    pub(super) fn start_service_verified_os(
        name: &str,
        canon_dir: &Path,
        expected_canon_binary: &Path,
    ) -> Result<ServiceStartOutcome> {
        if is_external_excluded_service(name) {
            bail!("安全护栏拦截：禁止由子树恢复器操作外部服务 {name}");
        }
        let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return Err(std::io::Error::last_os_error()).context("打开 SCM 失败");
        }
        let scm = ScHandle(scm);
        let wide = to_wide_null(name);
        let svc = unsafe {
            OpenServiceW(
                scm.0,
                wide.as_ptr(),
                SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )
        };
        if svc.is_null() {
            let code = unsafe { GetLastError() };
            return match code {
                ERROR_SERVICE_DOES_NOT_EXIST => Ok(ServiceStartOutcome::SkippedByPolicy(format!(
                    "{name} (已移除)"
                ))),
                ERROR_SERVICE_MARKED_FOR_DELETE => Ok(ServiceStartOutcome::SkippedUnavailable(
                    format!("{name} (待删锁定中)"),
                )),
                _ => Err(std::io::Error::last_os_error())
                    .with_context(|| format!("打开服务 {name} 准备恢复启动失败 (error {code})")),
            };
        }
        let svc = ScHandle(svc);

        // 1. 同一句柄复核服务路径严格等于原映像、无重解析点、非待删且非 disabled。
        let verify_once = || -> Option<ServiceStartOutcome> {
            match verify_service_handle_identity(svc.0, name, canon_dir, expected_canon_binary) {
                VerifiedHandleIdentity::Matched { start_mode } => {
                    if start_mode.eq_ignore_ascii_case("disabled") {
                        Some(ServiceStartOutcome::SkippedByPolicy(format!(
                            "{name} (已禁用)"
                        )))
                    } else {
                        None
                    }
                }
                VerifiedHandleIdentity::PendingDelete => Some(
                    ServiceStartOutcome::SkippedUnavailable(format!("{name} (DeleteFlag=1/待删)")),
                ),
                VerifiedHandleIdentity::UnverifiableOrDrifted(reason) => Some(
                    ServiceStartOutcome::SkippedUnavailable(format!("{name} ({reason})")),
                ),
            }
        };
        if let Some(skip) = verify_once() {
            return Ok(skip);
        }

        // 2. 同一句柄有限复查：若服务仍处 STOP_PENDING（如之前停服超时未决），最多等待 4 秒让其收敛。
        let mut waited_stop_pending = false;
        for _ in 0..40 {
            match query_status_on_handle(svc.0)? {
                ServiceLiveState::StopPending => {
                    waited_stop_pending = true;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                ServiceLiveState::Running | ServiceLiveState::StartPending => {
                    return Ok(ServiceStartOutcome::AlreadyRunning);
                }
                _ => break,
            }
        }
        if waited_stop_pending && let Some(skip) = verify_once() {
            return Ok(skip);
        }

        let cur = query_status_on_handle(svc.0)?;
        match cur {
            ServiceLiveState::Running | ServiceLiveState::StartPending => {
                return Ok(ServiceStartOutcome::AlreadyRunning);
            }
            ServiceLiveState::StopPending => {
                bail!("服务 {name} 在有限复查窗口内仍滞留 STOP_PENDING，未能恢复启动");
            }
            ServiceLiveState::Paused => {
                return Ok(ServiceStartOutcome::SkippedUnavailable(format!(
                    "{name} (当前为 PAUSED，未强启)"
                )));
            }
            ServiceLiveState::Stopped | ServiceLiveState::Other(_) => {}
        }

        // 3. 在同一已验证句柄上执行 StartServiceW 并等待进入 RUNNING。
        let ok = unsafe { StartServiceW(svc.0, 0, ptr::null()) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_ALREADY_RUNNING {
                return Ok(ServiceStartOutcome::AlreadyRunning);
            }
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("SCM 恢复启动服务 {name} 失败 (error {code})"));
        }
        for attempt in 0..100 {
            if query_status_on_handle(svc.0)? == ServiceLiveState::Running {
                return Ok(ServiceStartOutcome::Started);
            }
            if attempt + 1 < 100 {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        bail!("恢复启动服务 {name} 超时（10 秒内未进入 RUNNING 状态）")
    }
}

impl SubtreeServiceControl for RealSubtreeServiceControl {
    #[cfg(windows)]
    fn discover_services_in_dir(&self, canon_dir: &Path) -> Result<Vec<DiscoveredSubtreeService>> {
        win32_scm::discover_services_in_dir_os(canon_dir)
    }

    #[cfg(not(windows))]
    fn discover_services_in_dir(&self, _canon_dir: &Path) -> Result<Vec<DiscoveredSubtreeService>> {
        Ok(Vec::new())
    }

    #[cfg(windows)]
    fn stop_service_verified(
        &self,
        name: &str,
        canon_dir: &Path,
        expected_canon_binary: &Path,
    ) -> Result<ServiceStopOutcome> {
        win32_scm::stop_service_verified_os(name, canon_dir, expected_canon_binary)
    }

    #[cfg(not(windows))]
    fn stop_service_verified(
        &self,
        _name: &str,
        _canon_dir: &Path,
        _expected_canon_binary: &Path,
    ) -> Result<ServiceStopOutcome> {
        Ok(ServiceStopOutcome::Skipped {
            reason: "非 Windows 平台".into(),
            protect_process: false,
        })
    }

    #[cfg(windows)]
    fn start_service_verified(
        &self,
        name: &str,
        canon_dir: &Path,
        expected_canon_binary: &Path,
    ) -> Result<ServiceStartOutcome> {
        win32_scm::start_service_verified_os(name, canon_dir, expected_canon_binary)
    }

    #[cfg(not(windows))]
    fn start_service_verified(
        &self,
        _name: &str,
        _canon_dir: &Path,
        _expected_canon_binary: &Path,
    ) -> Result<ServiceStartOutcome> {
        Ok(ServiceStartOutcome::SkippedUnavailable(
            "非 Windows 平台".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Clone)]
    struct MockSvc {
        binary_path: PathBuf,
        /// 若为 `Some(None)` 表示同一句柄复核时配置不可解析；若为 `Some(Some(p))` 表示运行时路径已漂移至 `p`。
        live_binary_override: Option<Option<PathBuf>>,
        service_pid: Option<u32>,
        state: ServiceLiveState,
        start_mode: String,
        delete_flag: bool,
        dependencies: Vec<String>,
        active_dependents: Vec<String>,
        deleted: bool,
        stop_uncertain_reason: Option<String>,
        stop_reject_reason: Option<String>,
        race_stopped_on_stop: bool,
        race_missing_on_stop: bool,
    }

    impl MockSvc {
        fn new(binary_path: PathBuf, state: ServiceLiveState, start_mode: &str) -> Self {
            Self {
                binary_path,
                live_binary_override: None,
                service_pid: None,
                state,
                start_mode: start_mode.into(),
                delete_flag: false,
                dependencies: vec![],
                active_dependents: vec![],
                deleted: false,
                stop_uncertain_reason: None,
                stop_reject_reason: None,
                race_stopped_on_stop: false,
                race_missing_on_stop: false,
            }
        }
    }

    struct MockControl {
        services: RefCell<BTreeMap<String, MockSvc>>,
        events: RefCell<Vec<String>>,
        discover_error: RefCell<Option<String>>,
    }

    impl MockControl {
        fn new(items: Vec<(&str, MockSvc)>) -> Self {
            let mut map = BTreeMap::new();
            for (name, svc) in items {
                map.insert(name.to_string(), svc);
            }
            Self {
                services: RefCell::new(map),
                events: RefCell::new(Vec::new()),
                discover_error: RefCell::new(None),
            }
        }
    }

    impl SubtreeServiceControl for MockControl {
        fn discover_services_in_dir(
            &self,
            canon_dir: &Path,
        ) -> Result<Vec<DiscoveredSubtreeService>> {
            if let Some(ref err) = *self.discover_error.borrow() {
                bail!("{err}");
            }
            let mut out = Vec::new();
            for (name, svc) in self.services.borrow().iter() {
                if svc.deleted || is_external_excluded_service(name) {
                    continue;
                }
                if !path_is_strictly_under_ci(&svc.binary_path, canon_dir) {
                    continue;
                }
                out.push(DiscoveredSubtreeService {
                    name: name.clone(),
                    binary_path: svc.binary_path.clone(),
                    service_pid: svc.service_pid,
                    state: svc.state,
                    start_mode: svc.start_mode.clone(),
                    delete_flag: svc.delete_flag,
                    dependencies: svc.dependencies.clone(),
                    active_dependents: svc.active_dependents.clone(),
                    dependents_query_error: None,
                });
            }
            Ok(out)
        }

        fn stop_service_verified(
            &self,
            name: &str,
            canon_dir: &Path,
            expected_canon_binary: &Path,
        ) -> Result<ServiceStopOutcome> {
            let mut map = self.services.borrow_mut();
            let Some(svc) = map.get_mut(name) else {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: "服务已不存在".into(),
                    protect_process: false,
                });
            };
            if svc.deleted || svc.race_missing_on_stop {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: "竞态下服务已不存在（1060）".into(),
                    protect_process: false,
                });
            }
            if svc.delete_flag {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: "DeleteFlag=1".into(),
                    protect_process: true,
                });
            }
            let live_bin = match &svc.live_binary_override {
                Some(None) => {
                    return Ok(ServiceStopOutcome::Skipped {
                        reason: "同一句柄复核映像路径不可解析".into(),
                        protect_process: true,
                    });
                }
                Some(Some(p)) => p.clone(),
                None => svc.binary_path.clone(),
            };
            if !path_is_strictly_under_ci(&live_bin, canon_dir)
                || !canon_eq_ci(&live_bin, expected_canon_binary)
            {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: format!(
                        "同一句柄复核路径漂移（预期 {}，当前 {}）",
                        expected_canon_binary.display(),
                        live_bin.display()
                    ),
                    protect_process: true,
                });
            }
            if svc.start_mode.eq_ignore_ascii_case("disabled") {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: "启动类型为 disabled".into(),
                    protect_process: true,
                });
            }
            if svc.race_stopped_on_stop || svc.state == ServiceLiveState::Stopped {
                svc.state = ServiceLiveState::Stopped;
                return Ok(ServiceStopOutcome::Skipped {
                    reason: "竞态下服务已停（1062），无恢复义务".into(),
                    protect_process: false,
                });
            }
            if svc.state != ServiceLiveState::Running {
                return Ok(ServiceStopOutcome::Skipped {
                    reason: format!("当前状态 {:?} 非 RUNNING", svc.state),
                    protect_process: true,
                });
            }
            if let Some(ref rej) = svc.stop_reject_reason {
                return Ok(ServiceStopOutcome::StopRejected {
                    reason: rej.clone(),
                });
            }
            self.events.borrow_mut().push(format!("stop:{name}"));
            if let Some(ref unc) = svc.stop_uncertain_reason {
                svc.state = ServiceLiveState::StopPending;
                return Ok(ServiceStopOutcome::StopAcceptedUncertain {
                    orig_start_mode: svc.start_mode.clone(),
                    reason: unc.clone(),
                });
            }
            svc.state = ServiceLiveState::Stopped;
            Ok(ServiceStopOutcome::Stopped {
                orig_start_mode: svc.start_mode.clone(),
            })
        }

        fn start_service_verified(
            &self,
            name: &str,
            canon_dir: &Path,
            expected_canon_binary: &Path,
        ) -> Result<ServiceStartOutcome> {
            let mut map = self.services.borrow_mut();
            let Some(svc) = map.get_mut(name) else {
                return Ok(ServiceStartOutcome::SkippedByPolicy(format!(
                    "{name} (已移除)"
                )));
            };
            if svc.deleted {
                return Ok(ServiceStartOutcome::SkippedByPolicy(format!(
                    "{name} (已移除)"
                )));
            }
            if svc.delete_flag {
                return Ok(ServiceStartOutcome::SkippedUnavailable(format!(
                    "{name} (DeleteFlag=1/待删)"
                )));
            }
            let live_bin = match &svc.live_binary_override {
                Some(None) => {
                    return Ok(ServiceStartOutcome::SkippedUnavailable(format!(
                        "{name} (无法核实映像路径)"
                    )));
                }
                Some(Some(p)) => p.clone(),
                None => svc.binary_path.clone(),
            };
            if !path_is_strictly_under_ci(&live_bin, canon_dir)
                || !canon_eq_ci(&live_bin, expected_canon_binary)
            {
                return Ok(ServiceStartOutcome::SkippedUnavailable(format!(
                    "{name} (映像路径已漂移)"
                )));
            }
            if svc.start_mode.eq_ignore_ascii_case("disabled") {
                return Ok(ServiceStartOutcome::SkippedByPolicy(format!(
                    "{name} (已禁用)"
                )));
            }
            if svc.state.is_running_or_starting() {
                return Ok(ServiceStartOutcome::AlreadyRunning);
            }
            if svc.state == ServiceLiveState::StopPending {
                // 模拟有限复查后仍滞留 STOP_PENDING 时报错，否则若已被外部收敛为 Stopped 则正常恢复启动
                bail!("服务 {name} 仍滞留 STOP_PENDING");
            }
            if svc.state == ServiceLiveState::Paused {
                return Ok(ServiceStartOutcome::SkippedUnavailable(format!(
                    "{name} (当前为 PAUSED)"
                )));
            }
            svc.state = ServiceLiveState::Running;
            self.events.borrow_mut().push(format!("start:{name}"));
            Ok(ServiceStartOutcome::Started)
        }
    }

    #[test]
    fn suspend_and_restore_respects_dependency_order_original_state_policy_and_external_isolation()
    {
        let root = std::env::temp_dir().join(format!(
            "bettermipc_svc_suspend_mock_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let ver_dir = root.join("6.0.2.30");
        let outside_dir = root.join("MiDeviceService");
        fs::create_dir_all(&ver_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        let canon_ver = fs::canonicalize(&ver_dir).unwrap();
        let canon_out = fs::canonicalize(&outside_dir).unwrap();

        let mut micont = MockSvc::new(
            canon_ver.join(r"MiSmartShare\micont_service.exe"),
            ServiceLiveState::Running,
            "delayed-auto",
        );
        micont.dependencies = vec!["MiService".into()];
        micont.active_dependents = vec!["handoff_service".into(), "dist_service".into()];

        let mut handoff = MockSvc::new(
            canon_ver.join(r"MiSmartShare\handoff\handoff_svc.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        handoff.dependencies = vec!["micont_service".into()];

        let mut dist = MockSvc::new(
            canon_ver.join(r"MiSmartShare\dist_service.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        dist.dependencies = vec!["micont_service".into()];

        let ctrl = MockControl::new(vec![
            (
                "XiaomiService",
                MockSvc::new(
                    canon_ver.join("XiaomiService.exe"),
                    ServiceLiveState::Running,
                    "auto",
                ),
            ),
            ("micont_service", micont),
            ("handoff_service", handoff),
            ("dist_service", dist),
            (
                "MiPlayCastService",
                MockSvc::new(
                    canon_ver.join(r"MiSmartShare\MiPlayCastService.exe"),
                    ServiceLiveState::Stopped,
                    "demand",
                ),
            ),
            (
                "MiRemoteDeskService",
                MockSvc::new(
                    canon_ver.join("MiRemoteDeskService.exe"),
                    ServiceLiveState::Running,
                    "auto",
                ),
            ),
            (
                "MiDeviceService",
                MockSvc::new(
                    canon_out.join("MiDeviceService.exe"),
                    ServiceLiveState::Running,
                    "auto",
                ),
            ),
            (
                "MiService",
                MockSvc::new(
                    canon_out.join("MiService.exe"),
                    ServiceLiveState::Running,
                    "auto",
                ),
            ),
        ]);

        let suspension = suspend_subtree_services_with(&ver_dir, &ctrl).unwrap();
        let stopped_order = suspension.suspended_names();
        let pos = |name: &str| stopped_order.iter().position(|n| n == name).unwrap();
        assert!(pos("handoff_service") < pos("micont_service"));
        assert!(pos("dist_service") < pos("micont_service"));
        assert!(!stopped_order.iter().any(|n| n == "MiDeviceService"));
        assert!(!stopped_order.iter().any(|n| n == "MiService"));
        assert!(!stopped_order.iter().any(|n| n == "MiPlayCastService"));
        assert_eq!(suspension.already_stopped_names(), &["MiPlayCastService"]);
        assert_eq!(
            ctrl.services.borrow()["MiDeviceService"].state,
            ServiceLiveState::Running
        );
        assert_eq!(
            ctrl.services.borrow()["MiService"].state,
            ServiceLiveState::Running
        );

        let orig = suspension.originally_running_names();
        assert!(orig.contains("xiaomiservice"));
        assert!(orig.contains("micont_service"));
        assert!(orig.contains("handoff_service"));
        assert!(orig.contains("miremotedeskservice"));
        assert!(!orig.contains("miplaycastservice"));

        // 模拟应用期间：handoff_service 被 B2 删除、dist_service 被 B1 禁用、MiRemoteDeskService 被后台优化禁用
        {
            let mut map = ctrl.services.borrow_mut();
            map.get_mut("handoff_service").unwrap().deleted = true;
            map.get_mut("dist_service").unwrap().start_mode = "disabled".into();
            map.get_mut("MiRemoteDeskService").unwrap().start_mode = "disabled".into();
        }
        let mut policy_blocked = BTreeSet::new();
        policy_blocked.insert("handoff_service".into());
        policy_blocked.insert("dist_service".into());
        policy_blocked.insert("miremotedeskservice".into());

        let report = suspension.restore_with_control(&ctrl, &policy_blocked);
        assert!(report.errors.is_empty(), "{report:?}");
        assert!(report.restarted.iter().any(|n| n == "XiaomiService"));
        assert!(report.restarted.iter().any(|n| n == "micont_service"));
        assert_eq!(
            ctrl.services.borrow()["dist_service"].state,
            ServiceLiveState::Stopped
        );
        assert_eq!(
            ctrl.services.borrow()["MiRemoteDeskService"].state,
            ServiceLiveState::Stopped
        );
        assert_eq!(
            ctrl.services.borrow()["MiPlayCastService"].state,
            ServiceLiveState::Stopped
        );
        assert_eq!(report.skipped_by_policy.len(), 3);

        // 验证失败回滚场景：按严格逆依赖顺序恢复
        let mut micont2 = MockSvc::new(
            canon_ver.join(r"MiSmartShare\micont_service.exe"),
            ServiceLiveState::Running,
            "delayed-auto",
        );
        micont2.active_dependents = vec!["handoff_service".into()];
        let mut handoff2 = MockSvc::new(
            canon_ver.join(r"MiSmartShare\handoff\handoff_svc.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        handoff2.dependencies = vec!["micont_service".into()];
        let ctrl_fail = MockControl::new(vec![
            ("micont_service", micont2),
            ("handoff_service", handoff2),
        ]);
        let susp_fail = suspend_subtree_services_with(&ver_dir, &ctrl_fail).unwrap();
        let rep_fail = susp_fail.restore_with_control(&ctrl_fail, &BTreeSet::new());
        assert_eq!(
            rep_fail.restarted,
            vec!["micont_service".to_string(), "handoff_service".to_string()]
        );
        assert_eq!(
            ctrl_fail.events.borrow().as_slice(),
            &[
                "stop:handoff_service",
                "stop:micont_service",
                "start:micont_service",
                "start:handoff_service",
            ]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn external_active_dependent_is_never_touched_and_reported() {
        let root =
            std::env::temp_dir().join(format!("bettermipc_svc_ext_dep_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ver_dir = root.join("6.0.2.30");
        fs::create_dir_all(&ver_dir).unwrap();
        let canon_ver = fs::canonicalize(&ver_dir).unwrap();

        let discovered = vec![DiscoveredSubtreeService {
            name: "XiaomiService".into(),
            binary_path: canon_ver.join("XiaomiService.exe"),
            service_pid: Some(4242),
            state: ServiceLiveState::Running,
            start_mode: "auto".into(),
            delete_flag: false,
            dependencies: vec![],
            active_dependents: vec!["ExternalThirdPartyWatcher".into()],
            dependents_query_error: None,
        }];
        let (ordered, already_stopped, skipped, protected) = plan_stop_order(&discovered);
        assert!(ordered.is_empty());
        assert!(already_stopped.is_empty());
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].contains("ExternalThirdPartyWatcher"));
        assert_eq!(protected.len(), 1);
        assert_eq!(protected[0].name, "XiaomiService");
        assert_eq!(protected[0].service_pid, Some(4242));

        // 传递性外部依赖：handoff_service 有目录外活动依赖方 -> 两者均跳过并受保护
        let transitive = vec![
            DiscoveredSubtreeService {
                name: "micont_service".into(),
                binary_path: canon_ver.join(r"MiSmartShare\micont_service.exe"),
                service_pid: Some(1111),
                state: ServiceLiveState::Running,
                start_mode: "delayed-auto".into(),
                delete_flag: false,
                dependencies: vec![],
                active_dependents: vec!["handoff_service".into()],
                dependents_query_error: None,
            },
            DiscoveredSubtreeService {
                name: "handoff_service".into(),
                binary_path: canon_ver.join(r"MiSmartShare\handoff\handoff_svc.exe"),
                service_pid: Some(2222),
                state: ServiceLiveState::Running,
                start_mode: "auto".into(),
                delete_flag: false,
                dependencies: vec!["micont_service".into()],
                active_dependents: vec!["ExternalThirdPartyWatcher".into()],
                dependents_query_error: None,
            },
        ];
        let (ordered_t, _, skipped_t, protected_t) = plan_stop_order(&transitive);
        assert!(ordered_t.is_empty());
        assert_eq!(skipped_t.len(), 2);
        assert_eq!(protected_t.len(), 2);
        assert!(protected_t.iter().any(|p| p.name == "handoff_service"));
        assert!(protected_t.iter().any(|p| p.name == "micont_service"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stop_failure_protects_unstopped_service_from_kill_all_sweep_and_restores_stopped_siblings() {
        let root = std::env::temp_dir().join(format!(
            "bettermipc_svc_stop_fail_prot_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let ver_dir = root.join("6.0.2.30");
        fs::create_dir_all(&ver_dir).unwrap();
        let canon_ver = fs::canonicalize(&ver_dir).unwrap();

        let mut xiaomi_svc = MockSvc::new(
            canon_ver.join("XiaomiService.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        xiaomi_svc.service_pid = Some(9876);
        xiaomi_svc.stop_reject_reason = Some("模拟 SCM 拒绝停止 (AccessDenied)".into());

        let ctrl = MockControl::new(vec![
            ("XiaomiService", xiaomi_svc),
            (
                "handoff_service",
                MockSvc::new(
                    canon_ver.join(r"MiSmartShare\handoff\handoff_svc.exe"),
                    ServiceLiveState::Running,
                    "auto",
                ),
            ),
        ]);

        let susp = suspend_subtree_services_with(&ver_dir, &ctrl).unwrap();
        assert_eq!(susp.suspended_names(), vec!["handoff_service".to_string()]);
        assert_eq!(susp.stop_errors().len(), 1);
        assert!(susp.stop_errors()[0].contains("XiaomiService"));

        let excl = susp.process_kill_exclusions();
        assert!(excl.excluded_pids.contains(&9876));
        assert!(
            excl.match_reason(9876, &canon_ver.join("XiaomiService.exe"))
                .is_some()
        );
        assert!(
            excl.match_reason(12345, &canon_ver.join("XiaomiService.exe"))
                .is_some(),
            "即使 PID 变化，停服失败的服务镜像路径也必须受保护，禁止全扫绕过强杀"
        );
        assert!(
            excl.match_reason(12345, &canon_ver.join("XiaomiHost.exe"))
                .is_none()
        );

        let rep = susp.restore_with_control(&ctrl, &BTreeSet::new());
        assert_eq!(rep.restarted, vec!["handoff_service".to_string()]);
        assert!(rep.errors.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn path_drift_unverifiable_non_running_race_and_uncertain_stop_obligations_are_enforced() {
        let root = std::env::temp_dir().join(format!(
            "bettermipc_svc_same_handle_rules_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let ver_dir = root.join("6.0.2.30");
        let outside_dir = root.join("outside");
        fs::create_dir_all(&ver_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        let canon_ver = fs::canonicalize(&ver_dir).unwrap();
        let canon_out = fs::canonicalize(&outside_dir).unwrap();

        // 1. 停止前路径漂移至目录外、停止前配置不可解析 -> 跳过停服、无恢复义务、进程受保护
        let mut drifted_stop = MockSvc::new(
            canon_ver.join("DriftedStopSvc.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        drifted_stop.live_binary_override = Some(Some(canon_out.join("Evil.exe")));

        let mut unparseable_stop = MockSvc::new(
            canon_ver.join("UnparseableStopSvc.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        unparseable_stop.live_binary_override = Some(None);

        // 2. 原 PAUSED / STOP_PENDING / disabled / 竞态已停(1062) / 竞态已消失(1060) -> 绝不记恢复义务
        let paused_svc = MockSvc::new(
            canon_ver.join("PausedSvc.exe"),
            ServiceLiveState::Paused,
            "auto",
        );
        let stop_pending_svc = MockSvc::new(
            canon_ver.join("StopPendingSvc.exe"),
            ServiceLiveState::StopPending,
            "auto",
        );
        let disabled_running_svc = MockSvc::new(
            canon_ver.join("DisabledRunningSvc.exe"),
            ServiceLiveState::Running,
            "disabled",
        );
        let mut race_stopped_svc = MockSvc::new(
            canon_ver.join("RaceStoppedSvc.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        race_stopped_svc.race_stopped_on_stop = true;
        let mut race_missing_svc = MockSvc::new(
            canon_ver.join("RaceMissingSvc.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        race_missing_svc.race_missing_on_stop = true;

        // 3. STOP 已被接受但超时未决 -> 必须保留待恢复义务 + 保护进程 + 最终复查恢复与报告
        let mut uncertain_svc = MockSvc::new(
            canon_ver.join("UncertainStopSvc.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        uncertain_svc.service_pid = Some(5555);
        uncertain_svc.stop_uncertain_reason = Some("模拟 8 秒内未确认进入 STOPPED".into());

        // 4. 正常停止后，恢复启动前路径发生漂移/不可解析 -> 同一句柄复核必须跳过启动并报告
        let drift_on_start_svc = MockSvc::new(
            canon_ver.join("DriftOnStartSvc.exe"),
            ServiceLiveState::Running,
            "auto",
        );
        let unparseable_on_start_svc = MockSvc::new(
            canon_ver.join("UnparseableOnStartSvc.exe"),
            ServiceLiveState::Running,
            "auto",
        );

        let ctrl = MockControl::new(vec![
            ("DriftedStopSvc", drifted_stop),
            ("UnparseableStopSvc", unparseable_stop),
            ("PausedSvc", paused_svc),
            ("StopPendingSvc", stop_pending_svc),
            ("DisabledRunningSvc", disabled_running_svc),
            ("RaceStoppedSvc", race_stopped_svc),
            ("RaceMissingSvc", race_missing_svc),
            ("UncertainStopSvc", uncertain_svc),
            ("DriftOnStartSvc", drift_on_start_svc),
            ("UnparseableOnStartSvc", unparseable_on_start_svc),
        ]);

        let susp = suspend_subtree_services_with(&ver_dir, &ctrl).unwrap();
        // 仅有 UncertainStopSvc / DriftOnStartSvc / UnparseableOnStartSvc 产生了恢复义务
        let suspended_names = susp.suspended_names();
        assert_eq!(suspended_names.len(), 3, "{suspended_names:?}");
        assert!(suspended_names.iter().any(|n| n == "UncertainStopSvc"));
        assert!(suspended_names.iter().any(|n| n == "DriftOnStartSvc"));
        assert!(suspended_names.iter().any(|n| n == "UnparseableOnStartSvc"));
        assert_eq!(susp.uncertain_stop_names(), vec!["UncertainStopSvc"]);

        // 漂移/不可解析/暂停/待停/已禁用/停服未决均受进程强杀保护
        let excl = susp.process_kill_exclusions();
        for protected_bin in [
            "DriftedStopSvc.exe",
            "UnparseableStopSvc.exe",
            "PausedSvc.exe",
            "StopPendingSvc.exe",
            "DisabledRunningSvc.exe",
            "UncertainStopSvc.exe",
        ] {
            assert!(
                excl.match_reason(7777, &canon_ver.join(protected_bin))
                    .is_some(),
                "{protected_bin} 必须受进程强杀保护"
            );
        }
        assert!(excl.excluded_pids.contains(&5555));

        // 模拟恢复前变化：
        // - DriftOnStartSvc 路径漂移至同目录另一个 exe；
        // - UnparseableOnStartSvc 配置变为不可解析；
        // - UncertainStopSvc 在恢复复查时终于收敛为 Stopped（应成功恢复启动！）。
        {
            let mut map = ctrl.services.borrow_mut();
            map.get_mut("DriftOnStartSvc").unwrap().live_binary_override =
                Some(Some(canon_ver.join("OtherBinary.exe")));
            map.get_mut("UnparseableOnStartSvc")
                .unwrap()
                .live_binary_override = Some(None);
            map.get_mut("UncertainStopSvc").unwrap().state = ServiceLiveState::Stopped;
        }

        let rep = susp.restore_with_control(&ctrl, &BTreeSet::new());
        assert!(rep.errors.is_empty(), "{rep:?}");
        // UncertainStopSvc 已收敛为 Stopped 并恢复启动，且带有原停服未决标注
        assert!(
            rep.restarted.iter().any(|s| s.contains("UncertainStopSvc")),
            "停服未决服务必须保留恢复义务并在收敛后恢复启动: {rep:?}"
        );
        assert_eq!(
            ctrl.services.borrow()["UncertainStopSvc"].state,
            ServiceLiveState::Running
        );
        // 路径漂移与不可解析服务绝不可启动！
        assert_eq!(
            ctrl.services.borrow()["DriftOnStartSvc"].state,
            ServiceLiveState::Stopped
        );
        assert_eq!(
            ctrl.services.borrow()["UnparseableOnStartSvc"].state,
            ServiceLiveState::Stopped
        );
        assert_eq!(rep.skipped_unavailable.len(), 2, "{rep:?}");
        // Paused / StopPending / Disabled / RaceStopped 绝未被误启动！
        assert_eq!(
            ctrl.services.borrow()["PausedSvc"].state,
            ServiceLiveState::Paused
        );
        assert_eq!(
            ctrl.services.borrow()["StopPendingSvc"].state,
            ServiceLiveState::StopPending
        );
        assert_eq!(
            ctrl.services.borrow()["RaceStoppedSvc"].state,
            ServiceLiveState::Stopped
        );

        // 5. SCM 枚举失败必须返回 Err，绝不可空结果放行全杀
        *ctrl.discover_error.borrow_mut() =
            Some("EnumServicesStatusExW 多次返回 ERROR_MORE_DATA".into());
        assert!(suspend_subtree_services_with(&ver_dir, &ctrl).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resurgent_scm_service_excluded_from_direct_kill_and_stopped_via_scm_without_false_restart() {
        let root = std::env::temp_dir().join(format!(
            "bettermipc_svc_resurgent_handoff_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let ver_dir = root.join("6.0.2.30");
        let handoff_dir = ver_dir.join(r"MiSmartShare\handoff");
        fs::create_dir_all(&handoff_dir).unwrap();
        let canon_ver = fs::canonicalize(&ver_dir).unwrap();
        let handoff_bin = canon_ver.join(r"MiSmartShare\handoff\handoff_svc.exe");
        let pcyyb_bin = canon_ver.join(r"MiSmartShare\PcyybAssistant.exe");
        let xiaomi_svc_bin = canon_ver.join("XiaomiService.exe");

        // 初始快照：handoff_service 原本已停，XiaomiService 原本运行中
        let ctrl = MockControl::new(vec![
            (
                "handoff_service",
                MockSvc::new(handoff_bin.clone(), ServiceLiveState::Stopped, "demand"),
            ),
            (
                "XiaomiService",
                MockSvc::new(xiaomi_svc_bin.clone(), ServiceLiveState::Running, "auto"),
            ),
        ]);

        let mut susp = suspend_subtree_services_with(&ver_dir, &ctrl).unwrap();
        assert_eq!(susp.suspended_names(), vec!["XiaomiService".to_string()]);
        assert_eq!(susp.already_stopped_names(), &["handoff_service"]);

        // 即使 handoff_service 初始为已停，其映像 handoff_svc.exe 也必须纳入直接强杀排除集！
        // 而普通非服务进程 PcyybAssistant.exe 不在排除集内，仍按目录处理。
        let excl = susp.process_kill_exclusions();
        assert!(
            excl.match_reason(4321, &handoff_bin).is_some(),
            "已识别 SCM 服务 handoff_service 映像必须纳入直接强杀排除集"
        );
        assert!(
            excl.match_reason(4322, &xiaomi_svc_bin).is_some(),
            "已识别 SCM 服务 XiaomiService 映像必须纳入直接强杀排除集"
        );
        assert!(
            excl.match_reason(4323, &pcyyb_bin).is_none(),
            "普通非服务进程 PcyybAssistant.exe 不应被 SCM 排除"
        );

        // 模拟停服快照后：原已停的 handoff_service 与本次已停的 XiaomiService 均突然被拉起运行
        {
            let mut map = ctrl.services.borrow_mut();
            map.get_mut("handoff_service").unwrap().state = ServiceLiveState::Running;
            map.get_mut("XiaomiService").unwrap().state = ServiceLiveState::Running;
        }

        // 走 SCM 有限复核停止
        let recheck = susp.recheck_and_stop_resurgent_with(&ctrl).unwrap();
        assert_eq!(
            recheck.stopped_originally_stopped,
            vec!["handoff_service".to_string()]
        );
        assert_eq!(
            recheck.stopped_originally_running,
            vec!["XiaomiService".to_string()]
        );
        assert!(recheck.errors.is_empty());
        assert_eq!(
            ctrl.services.borrow()["handoff_service"].state,
            ServiceLiveState::Stopped
        );
        assert_eq!(
            ctrl.services.borrow()["XiaomiService"].state,
            ServiceLiveState::Stopped
        );
        // 关键：handoff_service 原已停，绝不加入 originally_running_names 或恢复列表！
        assert!(!susp.originally_running_names().contains("handoff_service"));
        assert!(susp.originally_running_names().contains("xiaomiservice"));

        let restore = susp.restore_with_control(&ctrl, &BTreeSet::new());
        assert_eq!(restore.restarted, vec!["XiaomiService".to_string()]);
        assert_eq!(
            ctrl.services.borrow()["XiaomiService"].state,
            ServiceLiveState::Running
        );
        assert_eq!(
            ctrl.services.borrow()["handoff_service"].state,
            ServiceLiveState::Stopped,
            "原已停的 handoff_service 复核停服后绝不可在恢复阶段误启动"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
