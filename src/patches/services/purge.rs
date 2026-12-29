//! 永久清理只接受当前版本的清单。逐项写入意图、删除和销账。
use super::*;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgePlan {
    pub version_dir: PathBuf,
    vault: PathBuf,
    state: ServicePruneState,
    items: Vec<Item>,
    protected_opt_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    old: bool,
    name: String,
    path: PathBuf,
    digest: Option<[u8; 32]>,
}

impl PurgePlan {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn summary(&self) -> String {
        let mut lines = vec![format!(
            "来源版本 {}，保险箱 {}，共 {} 项，永久删除后无法还原。",
            self.state
                .source_version
                .as_deref()
                .unwrap_or("无待清理备份"),
            self.vault.display(),
            self.items.len()
        )];
        if self.state.has_purged_history() {
            lines.push(format!(
                "此前已记录永久清理 {} 项。",
                self.state.purged_version_paths.len() + self.state.purged_old_versions.len()
            ));
        }
        for item in &self.items {
            let action = if item.digest.is_none() {
                "待补记已删除"
            } else if item.path.is_dir() {
                "删除整个目录"
            } else {
                "删除文件"
            };
            lines.push(format!("[{action}] {}", item.path.display()));
        }
        if !self.protected_opt_files.is_empty() {
            lines.push(format!(
                "• 另有 {} 项后台优化可逆隔离备份（{}）受保护未纳入本次清空，关闭对应开关或还原时仍可无损恢复。",
                self.protected_opt_files.len(),
                self.protected_opt_files.join("、")
            ));
        }
        lines.join("\n")
    }
}

fn entries(dir: &Path) -> Result<Vec<PathBuf>> {
    backup::ensure_no_reparse_point(dir)?;
    if !dir.try_exists()? {
        return Ok(Vec::new());
    }
    let mut entries = fs::read_dir(dir)?
        .map(|e| e.map(|v| v.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort();
    Ok(entries)
}

fn check_contents(dir: &Path, known: &[PathBuf], old: bool) -> Result<()> {
    for path in entries(dir)? {
        backup::ensure_no_reparse_point(&path)?;
        if known.contains(&path) {
            continue;
        }
        if !old && path.is_dir() {
            check_contents(&path, known, false)?;
        } else {
            bail!(
                "保险箱索引缺失或存在未登记的备份，已保留文件，请核对来源：{}",
                path.display()
            )
        }
    }
    Ok(())
}

fn check_index(dir: &Path, state: &ServicePruneState) -> Result<()> {
    check_index_allowing(dir, state, &[])
}

pub(super) fn check_index_allowing(
    dir: &Path,
    state: &ServicePruneState,
    extra_allowed_files: &[&str],
) -> Result<()> {
    let vault = backup::vault_root_for(dir);
    backup::ensure_no_reparse_point(&vault)?;
    for (old, base, list) in [
        (false, vault.join("files"), &state.vaulted_version_paths),
        (
            true,
            vault.join("old_versions"),
            &state.vaulted_old_versions,
        ),
    ] {
        let mut known = Vec::new();
        for name in list {
            if old {
                backup::ensure_safe_single_name(name)?;
            }
            let path = backup::safe_join_under(&base, name)?;
            if known.contains(&path) {
                bail!("保险箱索引重复：{name}")
            }
            known.push(path);
        }
        if !old {
            for rel in extra_allowed_files {
                let path = backup::safe_join_under(&base, rel)?;
                if !known.contains(&path) {
                    known.push(path);
                }
            }
            if let Some(opt_state) = crate::patches::background_opt::load_state_checked(dir)? {
                for rel in &opt_state.isolated_files {
                    if crate::patches::background_opt::CONTROLLED_OPT_ISOLATE_FILES
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(rel))
                    {
                        let path = backup::safe_join_under(&base, rel)?;
                        if known.contains(&path) {
                            bail!("保险箱索引与后台优化隔离记录重复：{rel}");
                        }
                        known.push(path);
                    }
                }
                for op in &opt_state.pending_ops {
                    if let crate::patches::background_opt::OptPendingOp::IsolateFile { rel_path }
                    | crate::patches::background_opt::OptPendingOp::RestoreIsolatedFile {
                        rel_path,
                    } = op
                        && crate::patches::background_opt::CONTROLLED_OPT_ISOLATE_FILES
                            .iter()
                            .any(|allowed| allowed.eq_ignore_ascii_case(rel_path))
                    {
                        let path = backup::safe_join_under(&base, rel_path)?;
                        if !known.contains(&path) {
                            known.push(path);
                        }
                    }
                }
            }
        }
        for op in &state.pending_ops {
            if let PendingOp::MoveToVault {
                rel_path,
                is_old_version,
            }
            | PendingOp::RevertVaultRestore {
                rel_path,
                is_old_version,
            } = op
                && old == *is_old_version
            {
                known.push(backup::safe_join_under(&base, rel_path)?);
            }
        }
        check_contents(&base, &known, old)?;
    }
    Ok(())
}

pub(super) fn check_recovery(dir: &Path, st: &ServicePruneState) -> Result<()> {
    if let Some((_, name)) = &st.pending_purge {
        bail!("上次清理在 {name} 中断，此项可能已不完整。请核实并重新预览清理，暂不自动恢复。")
    }
    check_index(dir, st)
}

// 比较确认前后的内容和目录结构。禁止递归经过重解析点。
fn digest(path: &Path, hash: &mut Sha256) -> Result<u64> {
    backup::ensure_no_reparse_point(path)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("备份路径无法辨识")?;
    hash.update((name.len() as u64).to_le_bytes());
    hash.update(name.as_bytes());
    let meta = fs::symlink_metadata(path)?;
    if meta.is_file() {
        hash.update([0]);
        hash.update(meta.len().to_le_bytes());
        let len = std::io::copy(&mut fs::File::open(path)?, hash)?;
        if len != meta.len() {
            bail!("读取期间备份大小发生变化：{}", path.display());
        }
        Ok(len)
    } else if meta.is_dir() {
        hash.update([1]);
        let children = entries(path)?;
        hash.update((children.len() as u64).to_le_bytes());
        children.iter().try_fold(0u64, |total, child| {
            total
                .checked_add(digest(child, hash)?)
                .context("归档大小超出范围")
        })
    } else {
        bail!("未知文件类型：{}", path.display())
    }
}

pub(crate) fn measure(path: &Path) -> Result<([u8; 32], u64)> {
    let mut hash = Sha256::new();
    let size = digest(path, &mut hash)?;
    Ok((hash.finalize().into(), size))
}

pub(crate) fn fingerprint(path: &Path) -> Result<[u8; 32]> {
    Ok(measure(path)?.0)
}

pub fn preview_purge(dir: &Path) -> Result<PurgePlan> {
    let vault = backup::vault_root_for(dir);
    let state = load_state_checked(dir)?.unwrap_or_default();
    check_cross_version_conflict(dir, &state).map_err(anyhow::Error::msg)?;
    if !state.pending_ops.is_empty() {
        bail!("存在未完成的变更记录，请先核对还原状态")
    }
    let opt_state = crate::patches::background_opt::load_state_checked(dir)?.unwrap_or_default();
    if !opt_state.pending_ops.is_empty() {
        bail!("后台优化存在未完成的变更记录，请先核对还原状态")
    }
    crate::patches::background_opt::preflight_vault_only(dir)?;
    check_index(dir, &state)?;
    let mut items = Vec::new();
    let groups = build_groups(&ServiceConfig::all_keep());
    for (old, base, list) in [
        (false, vault.join("files"), &state.vaulted_version_paths),
        (
            true,
            vault.join("old_versions"),
            &state.vaulted_old_versions,
        ),
    ] {
        for name in list {
            let path = backup::safe_join_under(&base, name)?;
            let pending = state.pending_purge.as_ref() == Some(&(old, name.clone()));
            if old {
                use crate::infra::process::{parse_version, verify_product};
                let n = parse_version(name).context("旧版目录名无法确认，已保留")?;
                if Some(n) >= version_dir_name(dir).as_deref().and_then(parse_version) {
                    bail!("不是更早版本：{name}")
                }
                if !pending {
                    verify_product(&path)?;
                }
            } else if !groups
                .iter()
                .any(|g| g.b2_remove_paths.contains(&name.as_str()))
                || is_protected_rel_path(name)
            {
                bail!("清单含非 B2 路径：{name}")
            }
            let digest = if path.try_exists()? {
                Some(fingerprint(&path)?)
            } else if pending {
                None
            } else {
                bail!("清单中的备份缺失：{name}")
            };
            items.push(Item {
                old,
                name: name.clone(),
                path,
                digest,
            });
        }
    }
    if let Some((old, name)) = &state.pending_purge {
        let pos = items
            .iter()
            .position(|i| i.old == *old && i.name == *name)
            .context("清理日志与保险箱索引不一致")?;
        items.swap(0, pos);
    }
    Ok(PurgePlan {
        version_dir: dir.to_owned(),
        vault,
        state,
        items,
        protected_opt_files: opt_state.isolated_files,
    })
}

pub(crate) fn execute(plan: &PurgePlan) -> Result<Vec<String>> {
    let dir = &plan.version_dir;
    if preview_purge(dir)? != *plan {
        bail!("清理清单或备份内容已有变化，请重新预览确认")
    }
    let mut state = plan.state.clone();
    let mut logs = vec![];
    for item in &plan.items {
        let name = &item.name;
        let path = &item.path;
        if let Some(expected) = item.digest {
            if fingerprint(path)? != expected {
                bail!("文件已改变，停止清理：{name}")
            }
            state.pending_purge = Some((item.old, name.clone()));
            save_state_to_disk(dir, &state)?;
            let result = if path.is_dir() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            };
            if let Err(e) = result {
                // 能确认内容未变时，撤销本项意图，仍允许用户还原剩余备份。
                if fingerprint(path).is_ok_and(|now| now == expected) {
                    state.pending_purge = None;
                    save_state_to_disk(dir, &state)?;
                    bail!(
                        "已清理 {} 项，{} 仍完整，可还原或重试清理：{e}",
                        logs.len(),
                        path.display()
                    )
                }
                bail!(
                    "已清理 {} 项，{} 清理中断，已保留待核对记录：{e}",
                    logs.len(),
                    path.display()
                )
            }
        }
        if path.try_exists()? {
            bail!("清理结果不确定，需重新核对：{name}")
        }
        if item.old {
            remove_ci(&mut state.vaulted_old_versions, name);
            push_unique(&mut state.purged_old_versions, name.clone());
        } else {
            remove_ci(&mut state.vaulted_version_paths, name);
            push_unique(&mut state.purged_version_paths, name.clone());
        }
        state.pending_purge = None;
        state.prune_unused_records();
        save_state_to_disk(dir, &state)?;
        logs.push(format!("已确认永久清理：{}", path.display()));
    }
    if logs.is_empty() {
        logs.push("保险箱中没有可清理的备份".into());
    }
    Ok(logs)
}
