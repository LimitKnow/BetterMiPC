//! 登录守护定义核对和 v1.0.3 升级。仅在已核验的安装上启用时接管遗留任务。
use super::*;
use std::collections::BTreeMap;

const LEGACY_DESCRIPTION: &str =
    "BetterMiPC LAN Continuity logon self-healing guard for micont_service.";
// v1.0.3 的完整 Arguments（包括所有开关），按 UTF-8 计算。测试用原版脚本独立复算。
const LEGACY_ARGS: &str = "fa7ff631f2126bad468e88df3f43a9a74db1ba6abca9fbdd26620b7772e7be85";
const TASK_NS: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";

fn guard_marker(version_dir: &Path) -> Result<String> {
    let owner = fs::canonicalize(version_dir.parent().unwrap_or(version_dir))?
        .to_string_lossy()
        .to_lowercase();
    Ok(format!(
        "BetterMiPC LAN Continuity Guard / {:x}",
        Sha256::digest(owner.as_bytes())
    ))
}

fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

type Fields = BTreeMap<String, String>;

/// 调度器会重排字段，省略默认值，并可能补上默认的 IdleSettings。
/// 比较所有元素的完整路径、属性和值。拒绝重名、混合文本和其它命名空间。
fn fields(xml: &str) -> Result<Fields> {
    fn collect(node: roxmltree::Node<'_, '_>, path: &str, out: &mut Fields) -> Result<()> {
        let tag = node.tag_name();
        let path = format!("{path}/{}", tag.name());
        if tag.namespace() != Some(TASK_NS) || out.contains_key(&path) {
            bail!("登录守护任务含重复或未知字段");
        }
        let value = if node.children().any(|n| n.is_element()) {
            if node
                .children()
                .any(|n| n.is_text() && !n.text().unwrap_or("").trim().is_empty())
            {
                bail!("登录守护任务含未识别的文本");
            }
            String::new()
        } else {
            let mut text = node.children().filter(|n| n.is_text());
            let value = text
                .next()
                .and_then(|n| n.text())
                .context("登录守护任务字段为空")?;
            if text.next().is_some() {
                bail!("登录守护任务字段不完整");
            }
            match path.as_str() {
                "/Task/Actions/Exec/Arguments" => digest(value),
                "/Task/Actions/Exec/Command" => value.to_ascii_lowercase(),
                "/Task/Principals/Principal/UserId"
                    if ["SYSTEM", r"NT AUTHORITY\SYSTEM"]
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(value)) =>
                {
                    "S-1-5-18".into()
                }
                _ => value.to_owned(),
            }
        };
        out.insert(path.clone(), value);
        for attr in node.attributes() {
            if attr.namespace().is_some() {
                bail!("登录守护任务属性异常");
            }
            out.insert(format!("{path}/@{}", attr.name()), attr.value().to_owned());
        }
        for child in node.children().filter(|n| n.is_element()) {
            collect(child, &path, out)?;
        }
        Ok(())
    }
    let doc = roxmltree::Document::parse(xml).context("无法核对登录守护任务 XML")?;
    let mut out = Fields::new();
    collect(doc.root_element(), "", &mut out)?;
    for (path, default) in [
        ("/Task/Triggers/LogonTrigger/Enabled", "true"),
        ("/Task/Settings/AllowHardTerminate", "true"),
        ("/Task/Settings/StartWhenAvailable", "false"),
        ("/Task/Settings/RunOnlyIfNetworkAvailable", "false"),
        ("/Task/Settings/AllowStartOnDemand", "true"),
        ("/Task/Settings/Enabled", "true"),
        ("/Task/Settings/Hidden", "false"),
        ("/Task/Settings/RunOnlyIfIdle", "false"),
        ("/Task/Settings/WakeToRun", "false"),
        ("/Task/Settings/Priority", "7"),
        ("/Task/Settings/IdleSettings", ""),
        ("/Task/Settings/IdleSettings/StopOnIdleEnd", "true"),
        ("/Task/Settings/IdleSettings/RestartOnIdle", "false"),
    ] {
        if out.get(path).is_some_and(|v| v == default) {
            out.remove(path);
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GuardKind {
    Managed,
    Recoverable,
    Legacy,
}

pub(super) struct GuardSpec {
    xml: String,
    current: Fields,
    legacy: Fields,
    intent: String,
}

impl GuardSpec {
    pub(super) fn new(version_dir: &Path, exec: &dyn ContinuityExecutor) -> Result<Self> {
        let xml = build_logon_task_xml(
            &exec.powershell_path()?,
            LOGON_TASK_NAME,
            &guard_marker(version_dir)?,
        );
        let current = fields(&xml)?;
        let mut legacy = current.clone();
        legacy.insert(
            "/Task/RegistrationInfo/Description".into(),
            LEGACY_DESCRIPTION.into(),
        );
        legacy.insert("/Task/Actions/Exec/Arguments".into(), LEGACY_ARGS.into());

        // 保持与先前 v1.0.4 已落盘的注册意图兼容。实机导出仍逐字段核验。
        let doc = roxmltree::Document::parse(&xml)?;
        let mut hasher = Sha256::new();
        for tag in [
            "URI",
            "Description",
            "Delay",
            "RunLevel",
            "Command",
            "Arguments",
        ] {
            let value = doc
                .descendants()
                .find(|n| n.has_tag_name(tag))
                .and_then(|n| n.text())
                .context("生成的守护任务缺少关键字段")?;
            hasher.update(value.as_bytes());
            hasher.update([0]);
        }
        let intent = format!("{:x}", hasher.finalize());
        Ok(Self {
            xml,
            current,
            legacy,
            intent,
        })
    }

    fn verify_pending(&self, state: &ContinuityFixState) -> Result<()> {
        if let Some(intent) = &state.pending_guard {
            if *intent != self.intent || state.guard_sha256.is_some() {
                bail!("守护任务的注册记录与当前安装不符，已停止操作");
            }
            if let Some(old) = &state.legacy_guard_xml
                && fields(old)? != self.legacy
            {
                bail!("旧版守护任务的迁移备份无法核实，已停止操作");
            }
        }
        Ok(())
    }

    fn classify(&self, state: &ContinuityFixState, xml: &str) -> Result<GuardKind> {
        let actual = fields(xml)?;
        if let Some(hash) = &state.guard_sha256 {
            // 已提交记录优先，不允许用已知旧版模板绕过外部修改检测。
            if state.logon_task_installed && *hash == digest(xml.trim()) && actual == self.current {
                return Ok(GuardKind::Managed);
            }
        } else if actual == self.current {
            return Ok(if state.pending_guard.is_some() {
                GuardKind::Managed
            } else {
                GuardKind::Recoverable
            });
        } else if actual == self.legacy
            && (state.pending_guard.is_none() || state.legacy_guard_xml.is_some())
        {
            return Ok(GuardKind::Legacy);
        }
        bail!(
            "同名守护任务 {LOGON_TASK_NAME} 的归属无法核实或已有外部修改，已保留任务。请核对任务和原安装目录的状态"
        );
    }

    pub(super) fn check(
        &self,
        state: &ContinuityFixState,
        exec: &dyn ContinuityExecutor,
    ) -> Result<Option<(GuardKind, String)>> {
        self.verify_pending(state)?;
        let Some(xml) = exec.task_definition(LOGON_TASK_NAME)? else {
            return Ok(None);
        };
        Ok(Some((self.classify(state, &xml)?, xml)))
    }
}

/// 创建不使用覆盖选项。无论是新建还是回滚，均先核对空位，再核对系统实际导出的完整定义。
fn register(
    version_dir: &Path,
    exec: &dyn ContinuityExecutor,
    xml: &str,
    expected: &Fields,
) -> Result<String> {
    if fields(xml)? != *expected || exec.query_task_exists(LOGON_TASK_NAME)? {
        bail!("守护定义不符或已有同名任务，已停止注册");
    }
    exec.create_task_from_xml(
        &backup::vault_root_for(version_dir),
        LOGON_TASK_NAME,
        &encode_utf16le_with_bom(xml),
    )?;
    let actual = exec
        .task_definition(LOGON_TASK_NAME)?
        .context("注册登录守护后未检测到任务，已保留记录")?;
    if fields(&actual)? != *expected {
        bail!("注册后守护任务定义与预期不符，已保留现场");
    }
    Ok(actual)
}

fn delete_verified(exec: &dyn ContinuityExecutor, xml: &str) -> Result<()> {
    if !exec.delete_task(LOGON_TASK_NAME, xml)? || exec.query_task_exists(LOGON_TASK_NAME)? {
        bail!("移除登录守护任务后未能核实结果，已保留重试记录");
    }
    Ok(())
}

pub(super) fn install_guard(
    version_dir: &Path,
    state: &mut ContinuityFixState,
    spec: &GuardSpec,
    exec: &dyn ContinuityExecutor,
) -> Result<String> {
    let current = spec.check(state, exec)?;
    let (actual, msg) = match current {
        Some((GuardKind::Managed, xml)) => {
            (xml, "已刷新登录自检守护计划任务状态（定义一致，未重写）")
        }
        Some((GuardKind::Recoverable, xml)) => {
            (xml, "已恢复当前安装的登录守护管理记录（未重写任务）")
        }
        existing => {
            // 旧任务可能没有状态文件。保留原有的登记标志，区分未完成迁移和旧版已管理的任务。
            if let Some((_, ref old)) = existing {
                state.legacy_guard_xml = Some(old.clone());
            } else if state.pending_guard.is_none() {
                state.legacy_guard_xml = None;
                state.logon_task_installed = false;
            }
            state.guard_sha256 = None;
            state.pending_guard = Some(spec.intent.clone());
            save_state(version_dir, state).context("写入守护任务备份和注册记录失败，未替换任务")?;
            if let Some((_, old)) = existing {
                delete_verified(exec, &old)?;
            }
            let actual = match register(version_dir, exec, &spec.xml, &spec.current) {
                Ok(xml) => xml,
                Err(err) => {
                    if let Some(old) = &state.legacy_guard_xml {
                        match register(version_dir, exec, old, &spec.legacy) {
                            Ok(_) => bail!(
                                "升级登录守护失败，已恢复原 v1.0.3 任务，可重试启用双层自愈。{err:#}"
                            ),
                            Err(rollback) => bail!(
                                "升级登录守护失败，未能恢复旧任务，已保留保险箱备份和重试记录。{err:#}。{rollback:#}"
                            ),
                        }
                    }
                    return Err(err);
                }
            };
            let msg = if state.legacy_guard_xml.is_some() {
                "已备份并升级 v1.0.3 登录守护任务"
            } else {
                "已注册登录自检守护计划任务"
            };
            (actual, msg)
        }
    };
    state.pending_guard = None;
    state.guard_sha256 = Some(digest(actual.trim()));
    state.logon_task_installed = true;
    save_state(version_dir, state)?;
    Ok(format!("✓ {msg}: {LOGON_TASK_NAME}"))
}

pub(super) fn remove_guard(
    version_dir: &Path,
    state: &mut ContinuityFixState,
    exec: &dyn ContinuityExecutor,
    logs: &mut Vec<String>,
) -> Result<()> {
    if !state.logon_task_installed && state.pending_guard.is_none() {
        return Ok(());
    }
    let spec = GuardSpec::new(version_dir, exec)?;
    let current = spec.check(state, exec)?;
    // 未完成接管时撤销，只恢复启用前的现场。成功迁移后关闭则移除受管任务。
    let interrupted = state.pending_guard.is_some() && !state.logon_task_installed;
    let preserve_legacy = interrupted && state.legacy_guard_xml.is_some();
    let mut old_present = false;
    if let Some((kind, xml)) = current {
        if kind == GuardKind::Recoverable {
            bail!("守护任务缺少对应的管理记录，已保留任务");
        }
        if kind == GuardKind::Legacy && preserve_legacy {
            old_present = true;
        } else {
            delete_verified(exec, &xml)?;
            logs.push(format!("✓ 已移除登录自检守护计划任务: {LOGON_TASK_NAME}"));
        }
    }
    if preserve_legacy
        && !old_present
        && let Some(old) = &state.legacy_guard_xml
    {
        register(version_dir, exec, old, &spec.legacy)?;
        logs.push("✓ 已恢复迁移前的 v1.0.3 登录守护任务".into());
    }
    state.logon_task_installed = false;
    state.pending_guard = None;
    state.guard_sha256 = None;
    state.legacy_guard_xml = None;
    save_state(version_dir, state)
}
