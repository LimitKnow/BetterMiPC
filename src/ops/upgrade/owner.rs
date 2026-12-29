//! 保险箱归属与版本路由。共享目录与旧版独立目录继续为对应旧版提供还原依据，不移动或改名。
use super::*;
use crate::patches::background_opt;
use services::ServicePruneState;

const OWNER: &str = "bettermipc-owner.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    schema: u32,
    version: String,
    files_only: bool,
    root_id: String,
    archive: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    applied_once: bool,
}

fn read_owner_at(
    vault: &Path,
    dir: &Path,
    expected_isolated_ver: Option<&str>,
) -> Result<Option<Owner>> {
    let file = backup::safe_join_under(vault, OWNER)?;
    if !file.try_exists()? {
        if let Some(ver) = expected_isolated_ver {
            if dir.file_name().and_then(|s| s.to_str()) == Some(ver) {
                anyhow::bail!("新版独立保险箱缺少归属记录，已停止，禁止回落到旧保险箱");
            }
            anyhow::bail!("旧版 {ver} 独立保险箱缺少归属记录，已停止，请先核对来源");
        }
        return Ok(None);
    }
    let record: Owner =
        serde_json::from_slice(&fs::read(&file)?).context("保险箱归属记录损坏，已保留原件")?;
    ensure!(
        record.schema == 1
            && process::is_supported_version(&record.version)
            && record.root_id == archive::root_id(dir)?,
        "保险箱的安装根或版本归属无效"
    );
    if let Some(ver) = expected_isolated_ver {
        ensure!(
            record.version == ver && record.archive.as_deref().is_none_or(valid_id),
            "新版保险箱的归档凭据无效"
        );
    } else {
        ensure!(record.archive.is_none(), "独立保险箱不得替换共享保险箱");
    }
    Ok(Some(record))
}

fn owner(dir: &Path) -> Result<Option<Owner>> {
    let vault = backup::vault_root_for(dir);
    let isolated = vault == backup::isolated_vault_for(dir);
    let expected = if isolated { Some(version(dir)?) } else { None };
    read_owner_at(&vault, dir, expected)
}

/// 当当前版本尚未启用自己的独立保险箱，但安装根中已存在更早版本的独立保险箱（如 6.0.2.30）时，
/// 严格校验该旧版独立保险箱的归属并作为升级来源，绝不允许新版本跳过旧版独立保险箱或回落混用。
fn prior_isolated_source(dir: &Path, scope: Option<bool>) -> Result<Option<String>> {
    if backup::vault_root_for(dir) == backup::isolated_vault_for(dir) {
        return Ok(None);
    }
    let Some(current) = dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| process::is_supported_version(s))
    else {
        return Ok(None);
    };
    let Some(root) = dir.parent() else {
        return Ok(None);
    };
    for ver in process::older_supported_versions(current).into_iter().rev() {
        if ver == process::VERSION_60039 {
            continue;
        }
        let iso = backup::safe_join_under(root, &format!("{}_{ver}", backup::VAULT_DIR_NAME))?;
        if matches!(fs::symlink_metadata(&iso), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        ensure!(iso.is_dir(), "旧版独立保险箱路径异常：{}", iso.display());
        let record = read_owner_at(&iso, dir, Some(ver))?.context("旧版独立保险箱缺少归属记录")?;
        ensure!(
            scope.is_none_or(|offline| offline == record.files_only),
            "保险箱的在线/离线模式不匹配"
        );
        let iso_dir = root.join(ver);
        let iso_state = services::load_state_checked(&iso_dir)?;
        let iso_legacy = iso_state
            .as_ref()
            .and_then(|st| st.source_version.as_deref());
        ensure!(
            iso_legacy.is_none_or(|name| name == ver),
            "保险箱归属和后台状态的版本记录冲突"
        );
        let iso_opt_state = background_opt::load_state_checked(&iso_dir)?;
        let iso_opt_legacy = iso_opt_state
            .as_ref()
            .and_then(|st| st.source_version.as_deref());
        ensure!(
            iso_opt_legacy.is_none_or(|name| name == ver),
            "保险箱归属和后台优化状态的版本记录冲突"
        );

        // 共享保险箱不得同时声明与该旧版独立保险箱或当前新版冲突的归属。
        let shared = backup::shared_vault_for(dir);
        if shared.try_exists()? {
            if let Some(shared_owner) = read_owner_at(&shared, dir, None)? {
                ensure!(
                    shared_owner.version != ver && shared_owner.version != current,
                    "同时发现冲突的共享保险箱（{}）与独立保险箱（{ver}），请先核对来源",
                    shared_owner.version
                );
            }
            if let Some(shared_src) = services::load_state_checked(dir)?
                .as_ref()
                .and_then(|st| st.source_version.as_deref())
            {
                ensure!(
                    shared_src != ver && shared_src != current,
                    "同时发现冲突的共享保险箱状态（{shared_src}）与独立保险箱（{ver}），请先核对来源"
                );
            }
            if let Some(shared_opt_src) = background_opt::load_state_checked(dir)?
                .as_ref()
                .and_then(|st| st.source_version.as_deref())
            {
                ensure!(
                    shared_opt_src != ver && shared_opt_src != current,
                    "同时发现冲突的共享保险箱后台优化状态（{shared_opt_src}）与独立保险箱（{ver}），请先核对来源"
                );
            }
        }
        return Ok(Some(ver.to_owned()));
    }
    Ok(None)
}

pub(super) fn source(
    dir: &Path,
    state: Option<&ServicePruneState>,
    opt_state: Option<&background_opt::BackgroundOptState>,
    scope: Option<bool>,
) -> Result<Option<String>> {
    if let Some(prior) = prior_isolated_source(dir, scope)? {
        return Ok(Some(prior));
    }
    let record = owner(dir)?;
    let legacy = state.and_then(|st| st.source_version.as_deref());
    let opt_legacy = opt_state.and_then(|st| st.source_version.as_deref());
    if let (Some(a), Some(b)) = (legacy, opt_legacy) {
        ensure!(a == b, "后台服务与后台优化状态的版本记录冲突（{a} vs {b}）");
    }
    if let Some(record) = record {
        ensure!(
            scope.is_none_or(|offline| offline == record.files_only),
            "保险箱的在线/离线模式不匹配"
        );
        ensure!(
            legacy.is_none_or(|name| name == record.version)
                && opt_legacy.is_none_or(|name| name == record.version),
            "保险箱归属和后台状态的版本记录冲突"
        );
        return Ok(Some(record.version));
    }
    if let Some(ver) = legacy.or(opt_legacy) {
        return Ok(Some(ver.to_owned()));
    }
    if !state.is_some_and(ServicePruneState::has_version_scoped_records)
        && !opt_state.is_some_and(background_opt::BackgroundOptState::has_any_persisted_data)
        && let Some(ver) = dir.file_name().and_then(|s| s.to_str())
        && process::is_supported_version(ver)
        && file_plan::has_verified_current_journal(dir)?
    {
        return Ok(Some(ver.to_owned()));
    }
    Ok(None)
}

pub(super) fn unattributed(
    dir: &Path,
    state: Option<&ServicePruneState>,
    opt_state: Option<&background_opt::BackgroundOptState>,
) -> Result<bool> {
    if dir.file_name().and_then(|v| v.to_str()) == Some(process::VERSION_60039) {
        return Ok(false);
    }
    let cont = continuity::load_state_checked(dir)?;
    Ok(state.is_some_and(ServicePruneState::has_any_persisted_data)
        || opt_state.is_some_and(background_opt::BackgroundOptState::has_any_persisted_data)
        || !cont.is_empty()
        || !cont.conflicts.is_empty()
        || read_saved_config(dir)?.is_some())
}

pub(in crate::ops) fn check_current(dir: &Path, scope: Option<bool>) -> Result<()> {
    let state = services::load_state_checked(dir)?;
    let opt_state = background_opt::load_state_checked(dir)?;
    if let Some(source) = source(dir, state.as_ref(), opt_state.as_ref(), scope)? {
        ensure!(
            dir.file_name().is_some_and(|name| name == source.as_str()),
            "跨版本隔离拦截：当前保险箱属于 {source}，请先使用「升级助手」或 upgrade check 核对"
        );
    } else {
        ensure!(
            !unattributed(dir, state.as_ref(), opt_state.as_ref())?,
            "当前共享保险箱来源未知，禁止按新版记录还原、清理或覆盖。请先使用「升级助手」或 upgrade check 核对"
        );
    }
    Ok(())
}

fn write(
    dir: &Path,
    vault: &Path,
    offline: bool,
    archive: Option<String>,
    applied_once: bool,
    overwrite: bool,
) -> Result<()> {
    let record = Owner {
        schema: 1,
        version: version(dir)?.into(),
        files_only: offline,
        root_id: archive::root_id(dir)?,
        archive,
        applied_once,
    };
    let path = backup::safe_join_under(vault, OWNER)?;
    let bytes = serde_json::to_vec_pretty(&record)?;
    if overwrite {
        backup::write_file_atomic(&path, &bytes)
    } else {
        backup::create_file_atomic(&path, &bytes)
    }
}

pub(in crate::ops) fn record_current(dir: &Path, offline: bool) -> Result<()> {
    if !dir
        .file_name()
        .and_then(|v| v.to_str())
        .is_some_and(process::is_supported_version)
        || owner(dir)?.is_some()
    {
        return Ok(());
    }
    let vault = backup::vault_root_for(dir);
    backup::ensure_trusted_vault_dir(&vault)?;
    write(dir, &vault, offline, None, false, false)
}

pub(in crate::ops) fn mark_applied_once(dir: &Path) -> Result<()> {
    let Some(record) = owner(dir)? else {
        return Ok(());
    };
    if record.applied_once {
        return Ok(());
    }
    let vault = backup::vault_root_for(dir);
    write(dir, &vault, record.files_only, record.archive, true, true)
}

pub(in crate::ops) fn has_applied_once(dir: &Path) -> bool {
    owner(dir).ok().flatten().is_some_and(|r| r.applied_once)
}

pub(super) fn activate(
    dir: &Path,
    offline: bool,
    id: Option<String>,
    guard: Option<String>,
) -> Result<PathBuf> {
    let dest = backup::isolated_vault_for(dir);
    backup::ensure_no_reparse_point(&dest)?;
    ensure!(!dest.try_exists()?, "新版保险箱已存在，请重新检查");
    let stage = archive::StagingDir::new(dir.parent().context("缺少安装根")?)?;
    write(dir, stage.path(), offline, id, false, false)?;
    if let Some(receipt) = guard {
        continuity::save_guard_receipt(stage.path(), receipt)?;
    }
    // 同卷发布。发布前任一失败都会通过 StagingDir 自动清理且不改变现有路由。
    stage.publish(&dest, "启用独立保险箱失败，已保留旧保险箱和归档")?;
    check_current(dir, Some(offline))?;
    Ok(dest)
}
