//! 升级时只做查询；受控清理仅解除本工具登记且经二次复核的 B1 残留。
use super::*;
use anyhow::ensure;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) enum B1Residue {
    Service {
        name: String,
        orig_start_mode: String,
    },
    OptService {
        name: String,
        orig_start_mode: String,
        orig_delayed_autostart: Option<u32>,
        verified_binary_path: String,
    },
    Task {
        name: String,
    },
    Ifeo {
        exe: String,
        orig_debugger: Option<String>,
    },
}

#[derive(Default)]
pub(crate) struct UpgradeAudit {
    pub notes: Vec<String>,
    pub blockers: Vec<String>,
    pub b1_residues: Vec<B1Residue>,
    // 比较两次核对结果，不把命令行、注册表内容或任务定义写入报告。
    pub evidence: Vec<[u8; 32]>,
}

fn points_to_any_version<'a>(command: &str, old_versions: &[&'a str]) -> Option<&'a str> {
    let norm = command.replace('/', "\\");
    old_versions.iter().copied().find(|old_ver| {
        let needle = format!("\\{old_ver}\\");
        norm.contains(&needle)
    })
}

fn check_service_registration(
    exec: &dyn SystemExecutor,
    name: &str,
    after: bool,
    stale_versions: &[&str],
    audit: &mut UpgradeAudit,
) -> Result<bool> {
    let mut blocked = false;
    if let Some(reg) = exec.query_service_reg_key(name)? {
        if reg.delete_flag {
            audit
                .blockers
                .push(format!("{name} 存在待删除标记，请先重启并复核"));
            return Ok(true);
        }
        let image = exec.query_service_image(name)?;
        if after
            && let Some(old_ver) = image
                .as_deref()
                .and_then(|cmd| points_to_any_version(cmd, stale_versions))
        {
            audit.blockers.push(format!(
                "{name} 仍引用 {old_ver} 的程序，请先通过官方安装程序修复"
            ));
            blocked = true;
        }
        audit.evidence.push(
            Sha256::digest(serde_json::to_vec(&(
                name,
                reg.start_mode,
                reg.depends_on,
                image,
            ))?)
            .into(),
        );
    }
    Ok(blocked)
}

fn task_points_to_version<'a>(raw_xml: &[u8], old_versions: &[&'a str]) -> Result<Option<&'a str>> {
    let normalized = normalize_task_xml_to_utf16le(raw_xml)?;
    let xml = decode_utf16_bom(&normalized)?.context("计划任务 XML 编码无效")?;
    let doc = roxmltree::Document::parse(&xml).context("计划任务定义不可读")?;
    for node in doc.descendants() {
        if node.is_element()
            && matches!(
                node.tag_name().name(),
                "Command" | "Arguments" | "WorkingDirectory"
            )
            && let Some(old_ver) = node
                .text()
                .and_then(|text| points_to_any_version(text, old_versions))
        {
            return Ok(Some(old_ver));
        }
    }
    Ok(None)
}

pub(crate) fn check_upgrade_records(
    dir: &Path,
    st: &ServicePruneState,
    offline: bool,
) -> Result<()> {
    ensure!(
        st.pending_ops.is_empty() && st.pending_purge.is_none(),
        "保险箱存在未完成的操作，请先按原版本的恢复提示处理"
    );
    ensure!(
        st.awaiting_reboot.is_empty(),
        "服务等待重启复核，请先重启并在原版本完成还原"
    );
    preflight_vault_and_state(dir)?;
    let vault = backup::vault_root_for(dir);
    for (base, items) in [
        ("files", &st.vaulted_version_paths),
        ("old_versions", &st.vaulted_old_versions),
    ] {
        for rel in items {
            ensure!(
                backup::safe_join_under(&vault.join(base), rel)?.try_exists()?,
                "索引中的备份已缺失，无法归档：{rel}"
            );
        }
    }
    let groups = build_groups(&ServiceConfig::all_keep());
    for rel in &st.renamed_disabled_files {
        ensure!(
            groups
                .iter()
                .any(|g| g.b1_disable_files.contains(&rel.as_str())),
            "存在未知的停用插件记录，请先核实来源"
        );
    }
    let service_names = st
        .disabled_services
        .keys()
        .chain(&st.deleted_services)
        .chain(&st.stopped_services)
        .chain(st.service_records.keys());
    let task_names = st
        .disabled_tasks
        .iter()
        .chain(&st.deleted_tasks)
        .chain(st.task_xml_sha256.keys());
    let exe_names = st
        .ifeo_blocked_exes
        .iter()
        .chain(st.orig_ifeo_debuggers.keys());
    for name in service_names {
        ensure!(
            !offline
                && groups
                    .iter()
                    .any(|g| g.win_services.contains(&name.as_str())),
            "离线副本含系统记录或服务名超出精简范围，拒绝迁移"
        );
    }
    for name in task_names {
        ensure!(
            !offline
                && groups
                    .iter()
                    .any(|g| g.scheduled_tasks.contains(&name.as_str())),
            "离线副本含系统记录或任务名超出精简范围，拒绝迁移"
        );
    }
    for name in exe_names {
        ensure!(
            !offline && groups.iter().any(|g| g.ifeo_exes.contains(&name.as_str())),
            "离线副本含系统记录或进程名超出精简范围，拒绝迁移"
        );
    }
    for name in &st.deleted_services {
        let path = backup::safe_join_under(&vault, &format!("services/{name}.reg"))?;
        validate_reg_backup_file(&path, name)?;
    }
    for name in &st.deleted_tasks {
        let rel = format!("tasks/{}", task_xml_safe_filename(name)?);
        let bytes =
            normalize_task_xml_to_utf16le(&fs::read(backup::safe_join_under(&vault, &rel)?)?)?;
        validate_task_xml_bytes(&bytes, Some(name))?;
        if let Some(hash) = st.task_xml_sha256.get(name) {
            ensure!(task_xml_digest(&bytes) == *hash, "任务备份摘要不符：{name}");
        }
    }
    Ok(())
}

pub(crate) fn inspect_upgrade_system(
    st: &ServicePruneState,
    after: bool,
    stale_versions: &[&str],
    audit: &mut UpgradeAudit,
) -> Result<()> {
    inspect_with(st, after, stale_versions, audit, &RealSystemExecutor)
}

pub(super) fn inspect_with(
    st: &ServicePruneState,
    after: bool,
    stale_versions: &[&str],
    audit: &mut UpgradeAudit,
    exec: &dyn SystemExecutor,
) -> Result<()> {
    let health = detect_micont_health_with_io(exec);
    audit.notes.push(format!(
        "互联核心 micont_service · {}",
        health.summary_text()
    ));
    if matches!(
        health,
        MicontHealth::Unknown(_)
            | MicontHealth::MarkedForDelete { .. }
            | MicontHealth::PendingReboot { .. }
    ) {
        audit
            .blockers
            .push("互联服务待重启或查询失败，请先核对系统状态".into());
    }
    let groups = build_groups(&ServiceConfig::all_keep());
    let names: BTreeSet<_> = groups
        .iter()
        .flat_map(|g| g.win_services.iter().copied())
        .collect();
    for &name in crate::config::PROTECTED_SERVICES {
        check_service_registration(exec, name, after, stale_versions, audit)?;
    }
    for svc in names {
        let deleted = st.deleted_services.iter().any(|s| s == svc);
        let disabled_orig = st.disabled_services.get(svc);
        let status = match query_service_info(exec, svc) {
            ServiceQuery::Exists {
                start_mode,
                was_running,
            } => {
                let reg_blocked =
                    check_service_registration(exec, svc, after, stale_versions, audit)?;
                let mut suffix = String::new();
                if after
                    && let Some(orig_mode) = disabled_orig
                    && start_mode == "disabled"
                {
                    let record_ok = validate_safe_service_name(svc).is_ok()
                        && validate_safe_start_mode(orig_mode).is_ok()
                        && orig_mode != "disabled"
                        && st
                            .service_records
                            .get(svc)
                            .is_none_or(|rec| rec.name == svc && rec.orig_start_mode == *orig_mode);
                    if !reg_blocked && record_ok {
                        audit.b1_residues.push(B1Residue::Service {
                            name: svc.to_string(),
                            orig_start_mode: orig_mode.clone(),
                        });
                        suffix = format!("（待解除旧 B1 禁用，确认后恢复为 {orig_mode}）");
                    } else {
                        audit
                            .blockers
                            .push(format!("{svc} 的旧禁用设置仍生效，须先核对启动类型"));
                    }
                }
                let origin = if deleted {
                    "旧记录为已删除，现已存在"
                } else {
                    "已安装"
                };
                let runtime = if was_running {
                    "运行中"
                } else {
                    "已停止"
                };
                format!("{origin}，{start_mode}，{runtime}{suffix}")
            }
            ServiceQuery::NotFound if deleted => "仍缺失，不导入旧注册表".into(),
            ServiceQuery::NotFound => "未安装".into(),
            ServiceQuery::PendingDeleteInScm { .. } | ServiceQuery::RegistryOnly { .. } => {
                audit.blockers.push(format!("{svc} 待删除或等待重启复核"));
                "状态未稳定".into()
            }
            ServiceQuery::OrphanPendingDelete => {
                audit.blockers.push(format!(
                    "{svc} 存在孤儿待删注册表键（SCM=1060 且 DeleteFlag=1），请先清理异常残留键并复核"
                ));
                "孤儿待删键".into()
            }
            ServiceQuery::Error(err) => bail!("无法核对服务 {svc}：{err}"),
        };
        audit.notes.push(format!("服务 {svc} · {status}"));
    }
    for task in groups
        .iter()
        .flat_map(|g| g.scheduled_tasks.iter().copied())
    {
        let deleted = st.deleted_tasks.iter().any(|s| s == task);
        let status = match query_task_xml(exec, task) {
            TaskQuery::NotFound if deleted => "仍缺失，不导入旧任务",
            TaskQuery::NotFound => "不存在",
            TaskQuery::Error(err) => bail!("无法核对任务 {task}：{err}"),
            TaskQuery::Exists { raw_xml } => {
                audit.evidence.push(Sha256::digest(&raw_xml).into());
                let stale_ver = task_points_to_version(&raw_xml, stale_versions)?;
                let stale_path = stale_ver.is_some();
                if after && let Some(old_ver) = stale_ver {
                    audit
                        .blockers
                        .push(format!("{task} 仍引用旧版目录 ({old_ver})，请先核对任务"));
                }
                let disabled =
                    task_xml_indicates_disabled(&raw_xml).context("无法辨识任务启用状态")?;
                if after && disabled && st.disabled_tasks.iter().any(|s| s == task) {
                    if !stale_path && validate_safe_task_name(task).is_ok() {
                        audit.b1_residues.push(B1Residue::Task {
                            name: task.to_string(),
                        });
                        "已禁用（待解除旧 B1 禁用，确认后重新启用）"
                    } else {
                        audit
                            .blockers
                            .push(format!("{task} 的旧禁用设置仍生效，请先核对任务"));
                        "已禁用"
                    }
                } else if disabled {
                    "已禁用"
                } else if deleted {
                    "旧记录为已删除，现已存在"
                } else {
                    "已启用"
                }
            }
        };
        audit.notes.push(format!("计划任务 {task} · {status}"));
    }
    for exe in groups.iter().flat_map(|g| g.ifeo_exes.iter().copied()) {
        if !st.ifeo_blocked_exes.iter().any(|s| s == exe) {
            continue;
        }
        let orig = find_map_ci(&st.orig_ifeo_debuggers, exe);
        let current = exec.query_ifeo_debugger(exe)?;
        audit
            .evidence
            .push(Sha256::digest(serde_json::to_vec(&(exe, &orig, &current))?).into());
        let status = if current == orig {
            "已恢复".to_string()
        } else if current.as_deref() == Some(IFEO_SILENT_STUB) {
            if after && validate_safe_exe_name(exe).is_ok() {
                audit.b1_residues.push(B1Residue::Ifeo {
                    exe: exe.to_string(),
                    orig_debugger: orig.clone(),
                });
                if orig.is_some() {
                    "拦截仍生效（待恢复旧版前已有的自定义调试器）".into()
                } else {
                    "拦截仍生效（待移除旧 B1 的 systray.exe 拦截）".into()
                }
            } else {
                "拦截仍生效".into()
            }
        } else {
            if after {
                audit
                    .blockers
                    .push(format!("{exe} 的进程拦截存在外部变更，拒绝自动覆盖"));
            }
            "与原值不同（存在外部变更）".into()
        };
        audit.notes.push(format!("进程拦截 {exe} · {status}"));
    }
    Ok(())
}

pub(crate) fn cleanup_upgrade_b1_residues(
    residues: &[B1Residue],
    stale_versions: &[&str],
) -> Result<Vec<String>> {
    cleanup_b1_with(residues, stale_versions, &RealSystemExecutor)
}

pub(super) fn cleanup_b1_with(
    residues: &[B1Residue],
    stale_versions: &[&str],
    exec: &dyn SystemExecutor,
) -> Result<Vec<String>> {
    let mut logs = Vec::new();
    for item in residues {
        match item {
            B1Residue::Ifeo { exe, orig_debugger } => {
                validate_safe_exe_name(exe)?;
                let cur = exec.query_ifeo_debugger(exe)?;
                if cur == *orig_debugger {
                    continue;
                }
                ensure!(
                    cur.as_deref() == Some(IFEO_SILENT_STUB),
                    "进程 {exe} 的 IFEO 拦截在清理前发生变化，已停止操作"
                );
                exec.set_ifeo_debugger(exe, orig_debugger.as_deref())?;
                ensure!(
                    exec.query_ifeo_debugger(exe)? == *orig_debugger,
                    "无法确认进程 {exe} 的 IFEO 拦截已解除"
                );
                logs.push(if orig_debugger.is_some() {
                    format!("✓ [清理旧 B1] 已恢复 {exe} 原有 IFEO 调试器")
                } else {
                    format!("✓ [清理旧 B1] 已移除 {exe} 的 IFEO 拦截")
                });
            }
            B1Residue::Service {
                name,
                orig_start_mode,
            } => {
                validate_safe_service_name(name)?;
                validate_safe_start_mode(orig_start_mode)?;
                ensure!(orig_start_mode != "disabled", "原启动类型无效");
                match query_service_info(exec, name) {
                    ServiceQuery::Exists { start_mode, .. } if start_mode == *orig_start_mode => {
                        continue;
                    }
                    ServiceQuery::Exists { start_mode, .. } if start_mode == "disabled" => {}
                    other => bail!("服务 {name} 状态在清理前发生变化，已停止：{other:?}"),
                }
                let res = exec.run(SystemTool::Sc, &["config", name, "start=", orig_start_mode]);
                if !res.ok {
                    bail!(
                        "恢复服务 {name} 启动类型为 {orig_start_mode} 失败：{}",
                        res.combined_text()
                    );
                }
                match query_service_info(exec, name) {
                    ServiceQuery::Exists { start_mode, .. } if start_mode == *orig_start_mode => {}
                    other => bail!("未能确认服务 {name} 启动类型已恢复：{other:?}"),
                }
                logs.push(format!(
                    "✓ [清理旧 B1] 已恢复服务 {name} 启动类型为 {orig_start_mode}"
                ));
            }
            B1Residue::OptService {
                name,
                orig_start_mode,
                orig_delayed_autostart,
                verified_binary_path,
            } => {
                logs.push(crate::patches::background_opt::cleanup_upgrade_opt_service(
                    name,
                    orig_start_mode,
                    *orig_delayed_autostart,
                    verified_binary_path,
                )?);
            }
            B1Residue::Task { name } => {
                validate_safe_task_name(name)?;
                match query_task_xml(exec, name) {
                    TaskQuery::Exists { raw_xml } => {
                        if let Some(old_ver) = task_points_to_version(&raw_xml, stale_versions)? {
                            bail!("计划任务 {name} 仍引用 {old_ver}，拒绝自动启用");
                        }
                        if task_xml_indicates_disabled(&raw_xml) == Some(false) {
                            continue;
                        }
                    }
                    other => bail!("计划任务 {name} 状态在清理前发生变化，已停止：{other:?}"),
                }
                let res = exec.run(SystemTool::Schtasks, &["/Change", "/TN", name, "/ENABLE"]);
                if !res.ok {
                    bail!("启用计划任务 {name} 失败：{}", res.combined_text());
                }
                match query_task_xml(exec, name) {
                    TaskQuery::Exists { raw_xml }
                        if task_xml_indicates_disabled(&raw_xml) == Some(false) => {}
                    other => bail!("未能确认计划任务 {name} 已启用：{other:?}"),
                }
                logs.push(format!("✓ [清理旧 B1] 已重新启用计划任务 {name}"));
            }
        }
    }
    Ok(logs)
}
