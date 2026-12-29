//! 小米电脑管家跨版本升级助手（6.0.0.39 / 6.0.2.30 → 6.0.2.47，兼容 6.0.0.39 → 6.0.2.30）。
//! 检查、归档、载入选择与应用是相互独立的操作。
use super::{lock_scope, read_saved_config, resolve_operation_dir};
use crate::config::SlimmerConfig;
use crate::infra::{backup, file_plan, process};
use crate::patches::{background_opt, continuity, services};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

mod archive;
mod owner;
pub use archive::Profile;
pub(super) use owner::{check_current, record_current};

fn version(dir: &Path) -> Result<&str> {
    dir.file_name()
        .and_then(|name| name.to_str())
        .filter(|s| process::is_supported_version(s))
        .context("升级助手仅适用于受支持版本（6.0.0.39 / 6.0.2.30 / 6.0.2.47），请直接选择版本目录")
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub(super) fn foreign_source(
    dir: &Path,
    state: Option<&services::ServicePruneState>,
    opt_state: Option<&background_opt::BackgroundOptState>,
) -> Result<Option<String>> {
    let source = owner::source(dir, state, opt_state, None)?;
    if source.is_none() && owner::unattributed(dir, state, opt_state)? {
        return Ok(Some("来源未知".into()));
    }
    Ok(source.filter(|src| !dir.file_name().is_some_and(|name| name == src.as_str())))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Action {
    Prepare,
    SwitchVault,
    Isolate,
    CleanB1AndIsolate,
}

impl Action {
    pub fn title(self) -> &'static str {
        match self {
            Self::Prepare => "保存升级前快照",
            Self::SwitchVault => "启用新版独立保险箱",
            Self::Isolate => "归档旧版并启用新版保险箱",
            Self::CleanB1AndIsolate => "清理已核实的旧 B1 残留并归档切换",
        }
    }

    pub fn ui_code(self) -> i32 {
        match self {
            Self::Prepare => 1,
            Self::SwitchVault => 2,
            Self::Isolate => 3,
            Self::CleanB1AndIsolate => 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Review {
    pub dir: PathBuf,
    pub files_only: bool,
    pub notes: Vec<String>,
    pub blockers: Vec<String>,
    pub action: Option<Action>,
    pub confirmation: String,
    pub profiles: Vec<Profile>,
    pub has_guard_receipt: bool,
}

impl Review {
    pub fn summary(&self) -> String {
        let mut lines = self.notes.clone();
        lines.extend(self.blockers.iter().map(|s| format!("暂停 · {s}")));
        if let Some(action) = self.action {
            lines.push(format!("下一步 · {}", action.title()));
        }
        if !self.profiles.is_empty() {
            lines.push(
                "可载入旧版界面与后台选择。请逐项复核，尤其是 B2 移除；互联自愈与后台优化新开关默认关闭。".into(),
            );
        }
        lines.join("\n")
    }
}

struct Plan {
    review: Review,
    source_dir: PathBuf,
    stale_versions: Vec<&'static str>,
    snapshot: Option<archive::Snapshot>,
    guard: Option<String>,
    b1_residues: Vec<services::B1Residue>,
}

fn locked<T>(
    target: Option<&Path>,
    offline: bool,
    f: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let (dir, _) = resolve_operation_dir(target, offline)?;
    version(&dir)?;
    let _vault = backup::OperationLock::acquire(&dir)?;
    let _system = lock_scope(&dir, offline, false)?;
    f(&dir)
}

fn vault_has_only_owner(vault: &Path) -> Result<bool> {
    fn visit(dir: &Path, is_root: bool) -> Result<bool> {
        if !dir.try_exists()? {
            return Ok(true);
        }
        backup::ensure_no_reparse_point(dir)?;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            backup::ensure_no_reparse_point(&path)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if !visit(&path, false)? {
                    return Ok(false);
                }
            } else if !(is_root && name == "bettermipc-owner.json") {
                return Ok(false);
            }
        }
        Ok(true)
    }
    visit(vault, true)
}

fn build(dir: &Path, offline: bool) -> Result<Plan> {
    let current = version(dir)?;
    let root = dir.parent().context("无法确定安装根")?;
    let current_state = services::load_state_checked(dir)?.unwrap_or_default();
    let current_opt_state = background_opt::load_state_checked(dir)?.unwrap_or_default();
    let source = owner::source(
        dir,
        Some(&current_state),
        Some(&current_opt_state),
        Some(offline),
    )?;
    let crossing = source.as_deref().is_some_and(|v| v != current);
    let unattributed = current != process::VERSION_60039
        && source.is_none()
        && owner::unattributed(dir, Some(&current_state), Some(&current_opt_state))?;
    if crossing {
        let src = source.as_deref().unwrap_or_default();
        ensure!(
            process::is_upgrade_pair(src, current),
            "仅支持向更高受支持版本升级（6.0.0.39 / 6.0.2.30 → 6.0.2.47，或 6.0.0.39 → 6.0.2.30），拒绝反向或未知版本的迁移"
        );
    }
    let source_dir = if let Some(src) = source.as_deref().filter(|v| *v != current) {
        root.join(src)
    } else {
        dir.to_path_buf()
    };
    backup::ensure_no_reparse_point(&source_dir)?;
    let current_vault = backup::vault_root_for(dir);
    let source_vault = backup::vault_root_for(&source_dir);
    if source_vault == backup::shared_vault_for(&source_dir) {
        let modern = backup::safe_join_under(root, backup::VAULT_DIR_NAME)?;
        let legacy = backup::safe_join_under(root, backup::LEGACY_VAULT_DIR_NAME)?;
        ensure!(
            !(modern.try_exists()? && legacy.try_exists()?),
            "同时发现两套共享保险箱，请先核对来源"
        );
    }
    let state = if source_vault == current_vault {
        current_state
    } else {
        services::load_state_checked(&source_dir)?.unwrap_or_default()
    };
    let opt_state = if source_vault == current_vault {
        current_opt_state
    } else {
        background_opt::load_state_checked(&source_dir)?.unwrap_or_default()
    };
    let raw_saved = read_saved_config(&source_dir)?;
    ensure!(
        raw_saved.as_ref().is_none_or(|c| c.files_only == offline),
        "保存配置的在线/离线范围与本次目标不同，拒绝迁移"
    );
    let saved = if unattributed { None } else { raw_saved };
    let stale_versions = process::older_supported_versions(current);
    let can_prepare_current = current != process::VERSION_60247;
    let current_has_active = if current == process::VERSION_60039 {
        true
    } else if can_prepare_current && !crossing && !unattributed {
        saved.is_some()
            || !state.is_empty()
            || !opt_state.is_empty()
            || !continuity::load_state_checked(dir)?.is_empty()
            || file_plan::has_verified_current_journal(dir)?
    } else {
        false
    };
    let before = !crossing && !unattributed && can_prepare_current && current_has_active;

    let mut audit = services::UpgradeAudit::default();
    let scope = if offline {
        "离线副本"
    } else {
        "已登记的安装"
    };
    audit
        .notes
        .push(format!("{current} · {scope} · {}", dir.display()));
    if source_vault != current_vault {
        audit
            .notes
            .push(format!("来源保险箱 · {}", source_vault.display()));
    }
    audit
        .notes
        .push(format!("当前保险箱 · {}", current_vault.display()));
    let mut profiles = Vec::new();
    let mut snapshot = None;
    let mut action = None;
    let guard = (|| -> Result<Option<String>> {
        services::check_upgrade_records(&source_dir, &state, offline)?;
        background_opt::check_upgrade_records(&source_dir, &opt_state, offline)?;
        if offline {
            audit
                .notes
                .push("未查询系统服务、计划任务或进程拦截设置。".into());
        } else {
            services::inspect_upgrade_system(&state, !before, &stale_versions, &mut audit)?;
            background_opt::inspect_upgrade_services(
                &opt_state,
                !before,
                &stale_versions,
                &mut audit,
            )?;
        }
        let guard = continuity::inspect_upgrade(&source_dir, offline, &mut audit)?;
        if before || crossing || unattributed {
            let (mut extras, partial_note) = if unattributed {
                (Vec::new(), None)
            } else {
                file_plan::upgrade_files(&source_dir, false, !before)?
            };
            if let Some(note) = partial_note {
                audit.notes.push(note);
            }
            if before {
                if extras.is_empty() {
                    file_plan::prepare(dir, None)?;
                }
                if saved.is_none()
                    && !state.has_any_persisted_data()
                    && !opt_state.has_any_persisted_data()
                    && extras.is_empty()
                    && continuity::load_state_checked(dir)?.is_empty()
                {
                    audit.notes.push(
                        "已无可归档的活动记录。核对原件和还原日志后，可自行安装新版。".into(),
                    );
                    return Ok(guard);
                }
            } else {
                file_plan::upgrade_files(dir, true, false)?;
                if unattributed {
                    audit.notes.push(
                        "共享保险箱未记录来源版本，无法自动导入旧版配置。确认后将按只读证据归档原保险箱（原地保留）并启用新版独立保险箱。".into(),
                    );
                } else {
                    let src_ver = source.as_deref().unwrap_or_default();
                    let clean_reverted = saved.is_none()
                        && !state.has_any_persisted_data()
                        && !opt_state.has_any_persisted_data()
                        && extras.is_empty()
                        && continuity::load_state_checked(&source_dir)?.is_empty()
                        && audit.b1_residues.is_empty()
                        && audit.blockers.is_empty()
                        && vault_has_only_owner(&source_vault)?;
                    if clean_reverted {
                        audit.notes.push(format!(
                            "旧版 {src_ver} 已完整还原，新版三份原件已核验。可直接启用新版独立保险箱（保留旧保险箱记录，不生成重复空快照）。"
                        ));
                        action = Some(Action::SwitchVault);
                        return Ok(guard);
                    }
                    audit.notes.push(format!(
                        "检测到覆盖升级 {src_ver} → {current}，新版三份原件已核验。"
                    ));
                    if !source_dir.try_exists()? {
                        audit
                            .notes
                            .push("原版本目录已消失，仅能保存现存保险箱，无法补回旧原件。".into());
                    }
                    if source_vault == backup::shared_vault_for(&source_dir) {
                        audit.notes.push(
                            "保留共享保险箱，启用新版独立目录。不导入旧服务、任务 XML 或文件。"
                                .into(),
                        );
                    } else {
                        audit.notes.push(format!(
                            "保留旧版独立保险箱（{}），启用新版独立目录。不导入旧服务、任务 XML 或文件。",
                            source_vault
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or_default()
                        ));
                    }
                }
            }
            if !unattributed {
                for rel in state
                    .renamed_disabled_files
                    .iter()
                    .chain(opt_state.disabled_plugins.iter())
                {
                    let name = format!("{rel}.disabled");
                    let path = backup::safe_join_under(&source_dir, &name)?;
                    if path.is_file() {
                        if !extras.iter().any(|x| x.eq_ignore_ascii_case(&name)) {
                            extras.push(name);
                        }
                    } else if before {
                        anyhow::bail!("缺少原版停用文件：{name}");
                    } else {
                        audit
                            .notes
                            .push(format!("旧停用文件已缺失，无法补回 · {name}"));
                    }
                }
            }
            audit.notes.push(format!(
                "后台记录 {} 项，旧目录备份及辅助文件 {} 项，{}。",
                state.total_items() + opt_state.total_items(),
                extras.len(),
                if saved.is_some() {
                    "有已保存的选择"
                } else {
                    "没有已保存的选择"
                }
            ));
            if state.has_purged_history() {
                audit
                    .notes
                    .push("曾永久清理过备份，快照无法恢复已清理的文件。".into());
            }
            if !audit.b1_residues.is_empty() {
                audit.notes.push(format!(
                    "检测到 {} 项已核实的旧 B1 残留。归档切换前将一并解除这些拦截/禁用态（不动外部修改）。",
                    audit.b1_residues.len()
                ));
            }
            let source_tag = if unattributed {
                archive::unknown_source_tag()
            } else if crossing {
                source.as_deref().unwrap_or(current)
            } else {
                current
            };
            let snap = archive::Snapshot::collect_with_source(
                &source_dir,
                source_tag,
                offline,
                before,
                saved.is_some(),
                extras,
            )?;
            audit.notes.push(format!(
                "快照数据 {:.2} MiB · {}",
                snap.data_bytes as f64 / 1_048_576.0,
                snap.path(dir)?.display()
            ));
            let exists = snap.preflight(dir)?;
            if before && exists {
                audit.notes.push(
                    "升级前快照已校验。请到「日志与保险箱」还原并复查，再自行安装新版。".into(),
                );
                return Ok(guard);
            }
            if before {
                audit
                    .notes
                    .push("先保存快照，再完整还原并复查。升级需自行运行官方安装程序。".into());
            }
            action = Some(if before {
                Action::Prepare
            } else if !audit.b1_residues.is_empty() {
                Action::CleanB1AndIsolate
            } else {
                Action::Isolate
            });
            snapshot = Some(snap);
        } else if saved.is_some() || !state.is_empty() || !opt_state.is_empty() {
            audit
                .notes
                .push("新版已有配置或活动记录。如需重新迁移，请先在新版还原并复查。".into());
        } else {
            file_plan::upgrade_files(dir, true, false)?;
            audit
                .notes
                .push("新版三份原件已核验，可按新版文件重新生成补丁。".into());
            profiles = archive::profiles(dir, offline, &mut audit.notes)?;
            if profiles.is_empty() {
                audit
                    .notes
                    .push("本安装根暂无可载入的旧版选择，可手动配置。".into());
            }
        }
        Ok(guard)
    })();
    let guard = guard.unwrap_or_else(|err| {
        audit.blockers.push(format!("{err:#}"));
        None
    });
    if !audit.blockers.is_empty() {
        action = None;
        profiles.clear();
    }
    let snap_id = snapshot.as_ref().map(archive::Snapshot::id).transpose()?;
    let confirmation = if let Some(action) = action {
        hash(&serde_json::to_vec(&(
            action,
            &snap_id,
            &audit.notes,
            &audit.evidence,
            &audit.b1_residues,
            &guard,
        ))?)
    } else {
        String::new()
    };
    let has_guard_receipt = !offline && has_pending_guard_receipt(dir);
    Ok(Plan {
        review: Review {
            dir: dir.to_path_buf(),
            files_only: offline,
            notes: audit.notes,
            blockers: audit.blockers,
            action,
            confirmation,
            profiles,
            has_guard_receipt,
        },
        source_dir,
        stale_versions,
        snapshot,
        guard,
        b1_residues: audit.b1_residues,
    })
}

/// 检查期间不创建保险箱、快照、配置文件，也不修改系统。
pub fn inspect(target: Option<&Path>, files_only: bool) -> Result<Review> {
    locked(target, files_only, |dir| Ok(build(dir, files_only)?.review))
}

fn confirmed(dir: &Path, offline: bool, action: Action, token: &str) -> Result<Plan> {
    let plan = build(dir, offline)?;
    ensure!(
        plan.review.action == Some(action) && valid_id(token) && plan.review.confirmation == token,
        "确认已失效或操作不匹配，请重新检查目标、文件与系统状态。\n{}",
        plan.review.summary()
    );
    Ok(plan)
}

pub fn has_pending_guard_receipt(dir: &Path) -> bool {
    if backup::vault_root_for(dir) != backup::isolated_vault_for(dir) {
        return false;
    }
    continuity::load_state_checked(dir)
        .map(|st| st.logon_task_installed && st.modified_services.is_empty())
        .unwrap_or(false)
}

pub fn has_applied_once(dir: &Path) -> bool {
    owner::has_applied_once(dir)
}

pub(in crate::ops) fn mark_applied_once(dir: &Path) -> Result<()> {
    owner::mark_applied_once(dir)
}

pub fn has_available_profiles(dir: &Path, files_only: bool) -> bool {
    let mut notes = Vec::new();
    archive::profiles(dir, files_only, &mut notes).is_ok_and(|list| !list.is_empty())
}

/// 显式确认后重新检查；快照校验或二次核对失败均不切换保险箱。
pub fn execute(
    target: Option<&Path>,
    files_only: bool,
    action: Action,
    token: &str,
) -> Result<Vec<String>> {
    locked(target, files_only, |dir| {
        let plan = confirmed(dir, files_only, action, token)?;
        execute_plan(dir, files_only, action, plan)
    })
}

/// CLI `upgrade archive` 专用的单锁执行入口，避免检查与执行之间重复全盘扫描。
pub fn execute_archive(
    target: Option<&Path>,
    files_only: bool,
    clean_b1: bool,
    token: &str,
) -> Result<Vec<String>> {
    locked(target, files_only, |dir| {
        let plan = build(dir, files_only)?;
        let action = match (clean_b1, plan.review.action) {
            (true, _) => Action::CleanB1AndIsolate,
            (false, Some(Action::SwitchVault)) => Action::SwitchVault,
            (false, Some(Action::CleanB1AndIsolate)) => {
                anyhow::bail!(
                    "检测到已核实的旧 B1 残留。如确认清理旧 B1 并切换，请显式追加 --clean-b1"
                );
            }
            (false, _) => Action::Isolate,
        };
        ensure!(
            plan.review.action == Some(action)
                && valid_id(token)
                && plan.review.confirmation == token,
            "确认已失效或操作不匹配，请重新检查目标、文件与系统状态。\n{}",
            plan.review.summary()
        );
        execute_plan(dir, files_only, action, plan)
    })
}

fn execute_plan(dir: &Path, files_only: bool, action: Action, plan: Plan) -> Result<Vec<String>> {
    let mut logs = Vec::new();
    match action {
        Action::Prepare => {
            let snapshot = plan.snapshot.context("缺少归档计划")?;
            let path = snapshot.publish(dir)?;
            let id = snapshot.id()?;
            logs.push(format!("已核验快照 · {}", path.display()));
            logs.push(format!("快照编号 · {id}"));
            logs.push("已保留原配置与备份。请先完整还原并复查，再安装新版。".into());
        }
        Action::SwitchVault => {
            let new = owner::activate(dir, files_only, None, plan.guard)?;
            logs.push(format!("已启用独立保险箱 · {}", new.display()));
            logs.push("未应用精简或修改系统。请查看可用快照或手动配置后再应用。".into());
        }
        Action::Isolate => {
            let snapshot = plan.snapshot.context("缺少归档计划")?;
            let path = snapshot.publish(dir)?;
            let id = snapshot.id()?;
            ensure!(path.is_dir(), "快照发布后缺失");
            logs.push(format!("已核验快照 · {}", path.display()));
            logs.push(format!("快照编号 · {id}"));
            let new = owner::activate(dir, files_only, Some(id), plan.guard)?;
            logs.push(format!("已启用独立保险箱 · {}", new.display()));
            logs.push("未应用精简或修改系统。请重新检查，选择快照，核对各项后再应用。".into());
        }
        Action::CleanB1AndIsolate => {
            ensure!(!files_only, "离线模式不允许清理系统 B1 残留");
            let snapshot = plan.snapshot.context("缺少归档计划")?;
            let path = snapshot.publish(dir)?;
            let id = snapshot.id()?;
            ensure!(path.is_dir(), "快照发布后缺失");
            logs.push(format!("已核验快照 · {}", path.display()));
            logs.push(format!("快照编号 · {id}"));
            logs.extend(services::cleanup_upgrade_b1_residues(
                &plan.b1_residues,
                &plan.stale_versions,
            )?);
            let state = services::load_state_checked(&plan.source_dir)?.unwrap_or_default();
            let opt_state =
                background_opt::load_state_checked(&plan.source_dir)?.unwrap_or_default();
            let mut recheck = services::UpgradeAudit::default();
            services::inspect_upgrade_system(&state, true, &plan.stale_versions, &mut recheck)?;
            background_opt::inspect_upgrade_services(
                &opt_state,
                true,
                &plan.stale_versions,
                &mut recheck,
            )?;
            let fresh_guard = continuity::inspect_upgrade(&plan.source_dir, false, &mut recheck)?;
            ensure!(
                recheck.blockers.is_empty() && recheck.b1_residues.is_empty(),
                "清理后系统复核仍存在未解除项或阻塞，已保留旧保险箱：\n{}",
                recheck.blockers.join("\n")
            );
            let new = owner::activate(dir, files_only, Some(id), fresh_guard)?;
            logs.push(format!("已启用独立保险箱 · {}", new.display()));
            logs.push("已清理旧 B1 残留并启用独立保险箱，尚未应用新版精简。".into());
        }
    }
    Ok(logs)
}

/// 返回选项，不写入已应用配置。新版实际应用仍走正常的预检与备份流程。
pub fn load_choices(target: Option<&Path>, files_only: bool, id: &str) -> Result<SlimmerConfig> {
    locked(target, files_only, |dir| {
        let current = version(dir)?;
        ensure!(
            !process::older_supported_versions(current).is_empty(),
            "只能在 6.0.2.30 或 6.0.2.47 上载入旧版选择"
        );
        let review = build(dir, files_only)?.review;
        ensure!(
            review.profiles.iter().any(|p| p.id == id),
            "所选快照不可用，请重新检查。\n{}",
            review.summary()
        );
        let cfg = archive::choices(dir, id, files_only)?;
        file_plan::prepare(dir, Some(&cfg)).context("新版补丁生成预检失败，未应用配置")?;
        Ok(cfg)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_dir_cleans_up_on_drop_without_publish() {
        let root = std::env::temp_dir().join(format!("bm_stage_drop_{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let stage_path = {
            let stage = archive::StagingDir::new(&root).unwrap();
            let p = stage.path().to_path_buf();
            fs::write(p.join("partial.bin"), b"data").unwrap();
            assert!(p.is_dir());
            p
        };
        assert!(!stage_path.exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&root);
    }
}
