//! 针对旧版 Demo 中 `Plugins\data` 因 `rubbish.db` 被占用导致的半移入死锁，
//! 提供严格验证、显式确认的无损恢复路径：
//! - 仅限当前受支持版本且保险箱归属、`source_version` 完全一致；
//! - 仅限 `vault\files\Plugins\data` 未登记半移入，严禁放行其他任意未登记孤儿备份；
//! - 静态文件按白名单（6.0.2.47 精确校验出厂 SHA-256）只补缺失，绝不覆盖现用文件；
//! - 动态库 `rubbish.db` 必须已在现用目录存在并与保险箱逐字节一致，绝不要求出厂哈希，也绝不强制覆盖；
//! - 任何内容冲突、额外文件、残缺备份、重解析点或状态漂移一律拒绝并保留双方原件。

use super::*;
use crate::infra::process;
use sha2::{Digest, Sha256};
use std::io::Read;

pub const PLUGINS_DATA_REL: &str = r"Plugins\data";
const PLUGINS_DATA_MARKER: &str = "bc40176faf25412aba25222375892f17";
const PLUGINS_DATA_DAT: &str = "rubbish.dat";
const PLUGINS_DATA_DB: &str = "rubbish.db";
const PLUGINS_DATA_TEMPLATE_DB: &str = "rubbish_template.db";

const EXPECTED_FILES: [&str; 4] = [
    PLUGINS_DATA_MARKER,
    PLUGINS_DATA_DAT,
    PLUGINS_DATA_DB,
    PLUGINS_DATA_TEMPLATE_DB,
];

// 6.0.2.47 出厂静态文件校验（rubbish.db 为运行时动态 SQLite 数据库，绝不绑定出厂哈希）
const V60247_MARKER_LEN: u64 = 0;
const V60247_MARKER_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const V60247_DAT_LEN: u64 = 539_251;
const V60247_DAT_SHA256: &str = "13fcf3a70b8d8896522fe2a73a1cdcf9bbbecc8d23d79f81194e2ae90ef4d74d";
const V60247_TEMPLATE_LEN: u64 = 24_576;
const V60247_TEMPLATE_SHA256: &str =
    "69e237e0937888574904b746dbabadb878ff5d1bce82eedb4d99e918e5bc6221";

const RECOVERY_TARGET_PROCESSES: &[&str] = &["XiaomiPcHost.exe", "XiaomiPCManager.exe"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartialRecoveryAction {
    /// 现用目录缺失的静态文件：从已校验的保险箱副本无损补回（不覆盖已有文件，恢复继承 ACL）。
    RestoreMissingStatic,
    /// 现用目录已存在且与保险箱副本逐字节一致：保持现用文件不动，仅在全部校验通过后清理保险箱重复副本。
    KeepLiveRemoveVaultDup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialRecoveryEntry {
    pub file_name: String,
    pub action: PartialRecoveryAction,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialVaultRecoveryPlan {
    pub version_dir: PathBuf,
    pub vault: PathBuf,
    pub source_version: String,
    pub files_only: bool,
    pub state_fingerprint: [u8; 32],
    pub running_target_processes: Vec<String>,
    pub registered_vault_count: usize,
    pub entries: Vec<PartialRecoveryEntry>,
    pub confirmation: String,
}

impl PartialVaultRecoveryPlan {
    pub fn restore_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.action == PartialRecoveryAction::RestoreMissingStatic)
            .count()
    }

    pub fn keep_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.action == PartialRecoveryAction::KeepLiveRemoveVaultDup)
            .count()
    }

    pub fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "检测到旧版中断遗留的 {PLUGINS_DATA_REL} 半移入状态（来源版本 {}，确认码 {}）",
                self.source_version, self.confirmation
            ),
            format!("目标版本目录: {}", self.version_dir.display()),
            format!("隔离保险箱  : {}", self.vault.display()),
            format!(
                "已登记备份  : {} 项（本次修复绝不修改、不还原、不清空这 {} 项已登记备份）",
                self.registered_vault_count, self.registered_vault_count
            ),
            String::new(),
            "本次无损修复计划：".to_string(),
        ];
        for entry in &self.entries {
            let short_sha = &entry.sha256[..12];
            match entry.action {
                PartialRecoveryAction::RestoreMissingStatic => {
                    lines.push(format!(
                        "  [补回缺失静态文件] {PLUGINS_DATA_REL}\\{}（{} 字节，SHA-256 {}...）",
                        entry.file_name, entry.size, short_sha
                    ));
                }
                PartialRecoveryAction::KeepLiveRemoveVaultDup => {
                    lines.push(format!(
                        "  [保留现用并去重]   {PLUGINS_DATA_REL}\\{}（{} 字节，已逐字节核对与保险箱一致，SHA-256 {}...）",
                        entry.file_name, entry.size, short_sha
                    ));
                }
            }
        }
        lines.push(format!(
            "  [清理重复副本]     确认全部 4 个文件在现用目录完整且逐字节一致后，移出未登记的保险箱重复目录 {}",
            self.vault.join("files").join(PLUGINS_DATA_REL).display()
        ));
        if !self.running_target_processes.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "⚠ 检测到目标目录当前仍有相关进程运行（{}）：\n  本无损修复只读取并核对现用 rubbish.db，绝不覆盖现用数据库；若该进程正独占占用或持续写入导致重核拦截，请按以下指引安全释放：\n  1. 先从任务栏右下角系统托盘右键彻底退出小米电脑管家；\n  2. 若任务管理器中仍有目标目录内的 {}，请先结束该进程；\n  3. 点击「刷新状态」后再点击「预览修复」重新预览，最后点击「确认修复」（确认前请勿手动覆盖 rubbish.db）。",
                self.running_target_processes.join("、"),
                self.running_target_processes.join(" / ")
            ));
        }
        lines.join("\n")
    }
}

fn is_plugins_data_rel(rel: &str) -> bool {
    rel.replace('/', "\\")
        .eq_ignore_ascii_case(PLUGINS_DATA_REL)
}

fn hash_file_streaming(path: &Path) -> Result<(u64, String)> {
    backup::ensure_no_reparse_point(path)?;
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("读取文件元数据失败: {}", path.display()))?;
    if !meta.is_file() {
        bail!(
            "安全护栏拦截：预期常规文件，发现异常对象 {}",
            path.display()
        );
    }
    let mut f = fs::File::open(path)
        .with_context(|| format!("无法读取文件（可能被进程独占占用）: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("读取文件内容失败: {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.checked_add(n as u64).context("文件大小溢出")?;
    }
    if total != meta.len() {
        bail!(
            "读取期间文件大小发生变化（可能正被后台进程写入）: {}",
            path.display()
        );
    }
    Ok((total, format!("{:x}", hasher.finalize())))
}

fn read_flat_regular_dir(dir: &Path, role: &str) -> Result<BTreeMap<String, PathBuf>> {
    backup::ensure_no_reparse_point(dir)?;
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("{role}目录不存在或不可访问: {}", dir.display()))?;
    if !meta.is_dir() {
        bail!("{role}路径不是有效目录，拒绝自动恢复: {}", dir.display());
    }
    let mut map = BTreeMap::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("枚举{role}目录失败: {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        backup::ensure_no_reparse_point(&path)?;
        let cmeta = fs::symlink_metadata(&path)?;
        if !cmeta.is_file() {
            bail!(
                "{role}目录包含非常规文件或子目录，拒绝自动恢复: {}",
                path.display()
            );
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let key = name.to_ascii_lowercase();
        if map.insert(key, path).is_some() {
            bail!("{role}目录存在大小写冲突的重复文件名: {name}");
        }
    }
    Ok(map)
}

fn check_expected_static_hash(version: &str, name: &str, size: u64, sha256: &str) -> Result<()> {
    if version != process::VERSION_60247 {
        bail!(
            "专用 {PLUGINS_DATA_REL} 半移入无损修复仅支持已验证出厂摘要的 {}（收到：{version}）",
            process::VERSION_60247
        );
    }
    let expected = match name {
        PLUGINS_DATA_MARKER => Some((V60247_MARKER_LEN, V60247_MARKER_SHA256)),
        PLUGINS_DATA_DAT => Some((V60247_DAT_LEN, V60247_DAT_SHA256)),
        PLUGINS_DATA_TEMPLATE_DB => Some((V60247_TEMPLATE_LEN, V60247_TEMPLATE_SHA256)),
        _ => None,
    };
    if let Some((exp_len, exp_sha)) = expected
        && (size != exp_len || !sha256.eq_ignore_ascii_case(exp_sha))
    {
        bail!(
            "保险箱静态文件 {PLUGINS_DATA_REL}\\{name} 与 {version} 出厂摘要不符（实测 {size} 字节 / {sha256}），拒绝恢复并保留全部文件"
        );
    }
    Ok(())
}

fn running_recovery_processes(version_dir: &Path, files_only: bool) -> Vec<String> {
    if files_only {
        return Vec::new();
    }
    process::list_running_in_dir(version_dir, RECOVERY_TARGET_PROCESSES).unwrap_or_default()
}

fn process_hint_suffix(running: &[String]) -> String {
    if running.is_empty() {
        String::new()
    } else {
        format!(
            "\n当前目标目录仍有相关进程运行（{}）。安全释放指引：1) 从系统托盘右键彻底退出小米电脑管家；2) 在任务管理器结束目标目录内的 {}；3) 刷新状态并点击「预览修复」重新预览后再点击「确认修复」（切勿手动覆盖 rubbish.db）。",
            running.join("、"),
            running.join(" / ")
        )
    }
}

fn compute_confirmation(
    version_dir: &Path,
    vault: &Path,
    source_version: &str,
    files_only: bool,
    state_fingerprint: &[u8; 32],
    running_target_processes: &[String],
    entries: &[PartialRecoveryEntry],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"bettermipc-partial-vault-recovery-v1\0");
    hasher.update(
        version_dir
            .to_string_lossy()
            .to_ascii_lowercase()
            .as_bytes(),
    );
    hasher.update(b"\0");
    hasher.update(vault.to_string_lossy().to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(source_version.as_bytes());
    hasher.update([u8::from(files_only)]);
    hasher.update(state_fingerprint);
    for proc_name in running_target_processes {
        hasher.update(proc_name.to_ascii_lowercase().as_bytes());
        hasher.update(b"\0");
    }
    for entry in entries {
        hasher.update(entry.file_name.as_bytes());
        hasher.update([match entry.action {
            PartialRecoveryAction::RestoreMissingStatic => 1u8,
            PartialRecoveryAction::KeepLiveRemoveVaultDup => 2u8,
        }]);
        hasher.update(entry.size.to_le_bytes());
        hasher.update(entry.sha256.as_bytes());
    }
    let digest = format!("{:x}", hasher.finalize());
    digest[..16].to_ascii_uppercase()
}

/// 只读检查是否存在可严格验证、无损恢复的 `Plugins\data` 半移入状态。
///
/// 返回值语义：
/// - `Ok(None)`：保险箱中不存在未登记的 `files\Plugins\data`（不是本半移入故障场景）。
/// - `Ok(Some(plan))`：通过全部安全与完整性不变量校验，返回可展示给用户显式二次确认的恢复计划。
/// - `Err(e)`：存在未登记的 `files\Plugins\data`，但触发冲突/篡改/残缺/额外文件/重解析点/跨版本等拦截条件。
pub fn inspect_partial_vault_recovery(
    version_dir: &Path,
    files_only: bool,
) -> Result<Option<PartialVaultRecoveryPlan>> {
    let vault = backup::vault_root_for(version_dir);
    backup::ensure_no_reparse_point(&vault)?;
    let vault_files = vault.join("files");
    backup::ensure_no_reparse_point(&vault_files)?;
    let vault_data = backup::safe_join_under(&vault_files, PLUGINS_DATA_REL)?;

    // 若未存在未登记的 vault\files\Plugins\data，则不属于本半移入场景
    match fs::symlink_metadata(&vault_data) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("读取保险箱路径失败: {}", vault_data.display()));
        }
        Ok(_) => {}
    }

    let state_opt = load_state_checked(version_dir)?;
    if let Some(ref st) = state_opt
        && st
            .vaulted_version_paths
            .iter()
            .any(|p| is_plugins_data_rel(p))
    {
        // 已正常登记在保险箱索引中，非未登记半移入残留
        return Ok(None);
    }

    // 确认进入半移入核验路径：仅对已验证出厂静态摘要的 6.0.2.47 开放，且以下任何不变量不满足均必须硬拒绝
    let cur_ver = version_dir_name(version_dir).context("无法识别目标版本目录名，拒绝自动恢复")?;
    if cur_ver != process::VERSION_60247 {
        bail!(
            "专用 {PLUGINS_DATA_REL} 半移入无损修复仅对已验证出厂静态摘要的 {} 开放（当前目录版本：{cur_ver}），已拒绝自动恢复并保留全部文件",
            process::VERSION_60247
        );
    }

    let state = state_opt.context(
        "保险箱缺少 service_prune_state.json，无法确认来源版本与登记状态，拒绝恢复未登记目录",
    )?;
    check_cross_version_conflict(version_dir, &state).map_err(anyhow::Error::msg)?;
    let Some(ref src_ver) = state.source_version else {
        bail!("保险箱状态缺少 source_version，拒绝恢复未登记目录");
    };
    if !src_ver.eq_ignore_ascii_case(&cur_ver) {
        bail!("保险箱来源版本 ({src_ver}) 与当前目录版本 ({cur_ver}) 不一致，拒绝恢复");
    }
    if let Some((_, pending_name)) = &state.pending_purge {
        bail!("存在未完成的永久清理记录 ({pending_name})，拒绝执行半移入恢复");
    }
    if state
        .purged_version_paths
        .iter()
        .any(|p| is_plugins_data_rel(p))
    {
        bail!("{PLUGINS_DATA_REL} 曾被记录为已永久清理，拒绝恢复冲突残留");
    }
    for op in &state.pending_ops {
        let allowed = matches!(
            op,
            PendingOp::MoveToVault {
                rel_path,
                is_old_version: false,
            } if is_plugins_data_rel(rel_path)
        );
        if !allowed {
            bail!("存在其他未收敛的写前操作日志（{op:?}），拒绝执行半移入恢复");
        }
    }

    // 校验除 Plugins\data 外不存在任何其他未登记孤儿备份，且后台优化状态无未收敛异常
    purge::check_index_allowing(version_dir, &state, &[PLUGINS_DATA_REL])?;
    crate::patches::background_opt::preflight_vault_only(version_dir)?;

    // 校验其余已登记备份自身无缺失或冲突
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
                bail!("已登记备份缺失且目标不存在，请先核实备份：{rel}");
            }
            if src.try_exists()? && dst.try_exists()? && !backup::paths_equal_recursive(&src, &dst)?
            {
                bail!("已登记备份与现用目标不一致，已保留双方文件：{rel}");
            }
        }
    }

    let running = running_recovery_processes(version_dir, files_only);
    let hint = process_hint_suffix(&running);

    let live_data = backup::safe_join_under(version_dir, PLUGINS_DATA_REL)?;
    let vault_entries = read_flat_regular_dir(&vault_data, "保险箱 Plugins\\data ")?;
    let live_entries = read_flat_regular_dir(&live_data, "现用 Plugins\\data ")?;

    // 拒绝任何白名单之外的额外文件（含 SQLite -wal/-shm/-journal 或未知残留）
    for key in vault_entries.keys() {
        if !EXPECTED_FILES.iter().any(|e| e.eq_ignore_ascii_case(key)) {
            bail!("保险箱 {PLUGINS_DATA_REL} 包含预期外的额外文件 `{key}`，拒绝自动恢复");
        }
    }
    for key in live_entries.keys() {
        if !EXPECTED_FILES.iter().any(|e| e.eq_ignore_ascii_case(key)) {
            bail!(
                "现用目录 {PLUGINS_DATA_REL} 包含预期外的额外文件 `{key}`（若为数据库日志 -wal/-shm/-journal，请先完全退出小米电脑管家与插件宿主后再重试），拒绝自动恢复{hint}"
            );
        }
    }

    // 保险箱副本必须完整包含全部 4 个预期文件（拒绝不完整备份）
    for expected in EXPECTED_FILES {
        if !vault_entries.contains_key(&expected.to_ascii_lowercase()) {
            bail!("保险箱 {PLUGINS_DATA_REL} 备份不完整，缺少预期文件 `{expected}`，拒绝自动恢复");
        }
    }

    let mut plan_entries = Vec::with_capacity(EXPECTED_FILES.len());
    for expected in EXPECTED_FILES {
        let key = expected.to_ascii_lowercase();
        let vault_path = &vault_entries[&key];
        let (vault_size, vault_sha) = hash_file_streaming(vault_path)?;

        if expected == PLUGINS_DATA_DB {
            if vault_size == 0 {
                bail!("保险箱 {PLUGINS_DATA_REL}\\{expected} 为空文件，拒绝自动恢复");
            }
            let Some(live_path) = live_entries.get(&key) else {
                bail!(
                    "现用目录缺少动态数据库 {PLUGINS_DATA_REL}\\{expected}，不符合因 rubbish.db 占用导致的半移入特征，拒绝自动覆盖或恢复"
                );
            };
            let (live_size, live_sha) = hash_file_streaming(live_path).with_context(|| {
                format!("读取现用动态库 {PLUGINS_DATA_REL}\\{expected} 失败{hint}")
            })?;
            let equal = backup::files_byte_equal(live_path, vault_path)
                .with_context(|| format!("逐字节比对 {PLUGINS_DATA_REL}\\{expected} 失败{hint}"))?;
            if !equal || live_size != vault_size || live_sha != vault_sha {
                bail!(
                    "现用动态库 {PLUGINS_DATA_REL}\\{expected}（{live_size} 字节）与保险箱副本（{vault_size} 字节）内容不一致，已拒绝恢复并保留双方文件（绝不覆盖现用数据库）{hint}"
                );
            }
            plan_entries.push(PartialRecoveryEntry {
                file_name: expected.to_string(),
                action: PartialRecoveryAction::KeepLiveRemoveVaultDup,
                size: live_size,
                sha256: live_sha,
            });
        } else {
            check_expected_static_hash(&cur_ver, expected, vault_size, &vault_sha)?;
            if let Some(live_path) = live_entries.get(&key) {
                let (live_size, live_sha) = hash_file_streaming(live_path)?;
                let equal = backup::files_byte_equal(live_path, vault_path)?;
                if !equal || live_size != vault_size || live_sha != vault_sha {
                    bail!(
                        "现用静态文件 {PLUGINS_DATA_REL}\\{expected} 与保险箱副本内容不一致，已拒绝恢复并保留双方文件"
                    );
                }
                plan_entries.push(PartialRecoveryEntry {
                    file_name: expected.to_string(),
                    action: PartialRecoveryAction::KeepLiveRemoveVaultDup,
                    size: live_size,
                    sha256: live_sha,
                });
            } else {
                plan_entries.push(PartialRecoveryEntry {
                    file_name: expected.to_string(),
                    action: PartialRecoveryAction::RestoreMissingStatic,
                    size: vault_size,
                    sha256: vault_sha,
                });
            }
        }
    }

    let state_bytes = serde_json::to_vec(&state)?;
    let state_fingerprint: [u8; 32] = Sha256::digest(&state_bytes).into();
    let confirmation = compute_confirmation(
        version_dir,
        &vault,
        src_ver,
        files_only,
        &state_fingerprint,
        &running,
        &plan_entries,
    );

    Ok(Some(PartialVaultRecoveryPlan {
        version_dir: version_dir.to_owned(),
        vault,
        source_version: src_ver.clone(),
        files_only,
        state_fingerprint,
        running_target_processes: running,
        registered_vault_count: state.vaulted_version_paths.len()
            + state.vaulted_old_versions.len(),
        entries: plan_entries,
        confirmation,
    }))
}

/// 在用户显式二次确认后，仅执行已核验的 `Plugins\data` 无损恢复（不触发常规全量还原、不改动其余已登记备份）。
pub fn execute_partial_vault_recovery(
    plan: &PartialVaultRecoveryPlan,
    files_only: bool,
) -> Result<Vec<String>> {
    let current = inspect_partial_vault_recovery(&plan.version_dir, files_only)?
        .context("未再检测到待修复的 Plugins\\data 半移入状态，请刷新状态后核对")?;
    if current != *plan {
        let hint = process_hint_suffix(&current.running_target_processes);
        bail!(
            "重核发现目标路径、目标进程、备份来源、来源状态或文件内容已发生变化，已中止修复并保留全部原文件，请重新预览核对后再确认{hint}"
        );
    }

    let vault = &plan.vault;
    let vault_data = backup::safe_join_under(&vault.join("files"), PLUGINS_DATA_REL)?;
    let live_data = backup::safe_join_under(&plan.version_dir, PLUGINS_DATA_REL)?;

    // 0. 任何补回写入之前，先只读探测整棵待去重保险箱目录树（vault\files\Plugins\data）无占用；
    // 若保险箱重复副本正被占用，立即零改动中止，避免先补回现用文件又在最终去重时删半死锁。
    if let Err(err) = backup::check_path_unlocked_for_move(&vault_data) {
        let hint = process_hint_suffix(&running_recovery_processes(&plan.version_dir, files_only));
        bail!(
            "待去重的保险箱重复目录正被占用，已中止修复（未写入现用目录，也未改动原保险箱备份）：{err:#}{hint}"
        );
    }

    let mut logs = vec![format!(
        "▶ 开始执行 {PLUGINS_DATA_REL} 半移入无损修复（确认码 {}，来源版本 {}）",
        plan.confirmation, plan.source_version
    )];

    // 1. 仅对现用目录缺失的静态文件执行非覆盖原子补回 + 恢复继承 ACL + 逐字节复核
    for entry in &plan.entries {
        if entry.action != PartialRecoveryAction::RestoreMissingStatic {
            continue;
        }
        let vfile = backup::safe_join_under(&vault_data, &entry.file_name)?;
        let lfile = backup::safe_join_under(&live_data, &entry.file_name)?;
        if lfile.try_exists()? {
            bail!(
                "准备补回 {PLUGINS_DATA_REL}\\{} 时发现目标已存在，已拒绝覆盖并中止修复",
                entry.file_name
            );
        }
        let bytes = fs::read(&vfile)
            .with_context(|| format!("读取保险箱静态文件失败: {}", vfile.display()))?;
        let actual_sha = format!("{:x}", Sha256::digest(&bytes));
        if bytes.len() as u64 != entry.size || !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
            bail!(
                "写入前复核 {PLUGINS_DATA_REL}\\{} 摘要变化，已中止修复",
                entry.file_name
            );
        }
        backup::create_file_atomic(&lfile, &bytes)?;
        backup::reset_dacl_to_inherit_recursive(&lfile)?;
        if !backup::files_byte_equal(&lfile, &vfile)? {
            bail!(
                "补回 {PLUGINS_DATA_REL}\\{} 后逐字节校验失败，已保留保险箱副本并中止清理",
                entry.file_name
            );
        }
        logs.push(format!(
            "✓ [无损补回] {PLUGINS_DATA_REL}\\{}（{} 字节，已核验摘要并恢复继承权限）",
            entry.file_name, entry.size
        ));
    }

    for entry in &plan.entries {
        if entry.action == PartialRecoveryAction::KeepLiveRemoveVaultDup {
            logs.push(format!(
                "• [保持未动] {PLUGINS_DATA_REL}\\{}（{} 字节，与保险箱副本逐字节一致，未覆盖）",
                entry.file_name, entry.size
            ));
        }
    }

    // 2. 清理未登记保险箱重复目录前，最终逐字节复核整个 Plugins\data 与保险箱完全一致
    if !backup::paths_equal_recursive(&live_data, &vault_data)? {
        let hint = process_hint_suffix(&running_recovery_processes(&plan.version_dir, files_only));
        bail!(
            "最终逐字节复核未通过（现用 {PLUGINS_DATA_REL} 在修复期间可能被进程改动），已保留保险箱副本与全部文件{hint}"
        );
    }

    // 先在同卷将 vault\files\Plugins\data 原子移出 files 索引树到受控受保护的暂存目录，再执行清理；
    // 若此时发生占用，原目录将保持完整不被删半，也不会破坏已恢复的现用目录。
    backup::atomic_evict_dir_via_vault_staging(vault, &vault_data).with_context(|| {
        let hint = process_hint_suffix(&running_recovery_processes(&plan.version_dir, files_only));
        format!(
            "移除已核验的保险箱重复目录失败（已恢复的现用文件与保险箱原备份均保持完整未删半）{hint}"
        )
    })?;
    if let Some(vault_plugins) = vault_data.parent()
        && vault_plugins.is_dir()
    {
        // 仅当空目录时尝试清理，绝不触碰其余已登记插件备份
        let _ = fs::remove_dir(vault_plugins);
    }
    logs.push(format!(
        "✓ [清理重复备份] 已原子移出并清理未登记的重复副本 {}",
        vault_data.display()
    ));

    // 3. 若 state.pending_ops 恰好留有针对 Plugins\data 的 MoveToVault，则仅清除该条 WAL；其余记录原封不动
    if let Some(mut state) = load_state_checked(&plan.version_dir)? {
        let before = state.pending_ops.len();
        state.pending_ops.retain(|op| {
            !matches!(
                op,
                PendingOp::MoveToVault {
                    rel_path,
                    is_old_version: false,
                } if is_plugins_data_rel(rel_path)
            )
        });
        if state.pending_ops.len() != before {
            save_state_to_disk(&plan.version_dir, &state)?;
            logs.push("✓ [写前日志] 已收敛 Plugins\\data 遗留的 MoveToVault 记录".into());
        }
    }

    // 4. 后置验证：保险箱索引现应完全通过标准预检
    preflight_vault_and_state(&plan.version_dir)
        .context("修复后保险箱预检未通过，请人工核对保险箱目录")?;

    logs.push(format!(
        "★ {PLUGINS_DATA_REL} 半移入无损修复完成，其余 {} 项已登记备份与历史记录保持未动。现在可按需重新应用或执行完整还原。",
        plan.registered_vault_count
    ));
    Ok(logs)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempCase(PathBuf);

    impl TempCase {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "bettermipc_partial_rec_{tag}_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for TempCase {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn registered_state(version: &str) -> ServicePruneState {
        ServicePruneState {
            source_version: Some(version.into()),
            vaulted_version_paths: vec!["XaAppStore.exe".into()],
            ..Default::default()
        }
    }

    fn seed_unregistered_plugins_data(
        root: &Path,
        version: &str,
        live_files: &[(&str, &[u8])],
        vault_files: &[(&str, &[u8])],
        state: Option<ServicePruneState>,
    ) -> PathBuf {
        let ver = root.join(version);
        let live_data = ver.join(PLUGINS_DATA_REL);
        let vault = backup::vault_root_for(&ver);
        let vault_data = vault.join("files").join(PLUGINS_DATA_REL);
        fs::create_dir_all(&live_data).unwrap();
        fs::create_dir_all(&vault_data).unwrap();
        for (name, bytes) in live_files {
            fs::write(live_data.join(name), bytes).unwrap();
        }
        for (name, bytes) in vault_files {
            fs::write(vault_data.join(name), bytes).unwrap();
        }
        if let Some(st) = state {
            for rel in &st.vaulted_version_paths {
                let p = vault.join("files").join(rel);
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent).unwrap();
                }
                if !p.exists() {
                    fs::write(&p, b"registered-b2-fixture").unwrap();
                }
            }
            save_state_to_disk(&ver, &st).unwrap();
            assert!(
                vault.join("service_prune_state.json").is_file(),
                "测试夹具必须实际落盘 service_prune_state.json"
            );
        }
        ver
    }

    #[test]
    fn returns_none_when_absent_or_already_registered() {
        let case = TempCase::new("none");
        let ver = case.0.join("6.0.2.47");
        fs::create_dir_all(ver.join("dist")).unwrap();
        assert!(
            inspect_partial_vault_recovery(&ver, true)
                .unwrap()
                .is_none()
        );

        let vault = backup::vault_root_for(&ver);
        let vault_data = vault.join("files").join(PLUGINS_DATA_REL);
        fs::create_dir_all(&vault_data).unwrap();
        fs::write(vault_data.join(PLUGINS_DATA_MARKER), b"").unwrap();
        let st = ServicePruneState {
            source_version: Some("6.0.2.47".into()),
            vaulted_version_paths: vec![PLUGINS_DATA_REL.into()],
            ..Default::default()
        };
        save_state_to_disk(&ver, &st).unwrap();
        assert!(
            inspect_partial_vault_recovery(&ver, true)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_unsupported_versions_including_60039_and_60230() {
        for ver_name in ["6.0.0.39", "6.0.2.30", "6.0.2.48"] {
            let case = TempCase::new(&format!("ver_{}", ver_name.replace('.', "_")));
            let ver = seed_unregistered_plugins_data(
                &case.0,
                ver_name,
                &[(PLUGINS_DATA_DB, b"db"), (PLUGINS_DATA_TEMPLATE_DB, b"tpl")],
                &[
                    (PLUGINS_DATA_MARKER, b""),
                    (PLUGINS_DATA_DAT, b"dat"),
                    (PLUGINS_DATA_DB, b"db"),
                    (PLUGINS_DATA_TEMPLATE_DB, b"tpl"),
                ],
                Some(registered_state(ver_name)),
            );
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(
                format!("{err:#}").contains("6.0.2.47"),
                "未验证静态摘要的版本 {ver_name} 必须被硬拒绝: {err:#}"
            );
        }
    }

    #[test]
    fn rejects_state_anomalies_orphans_extra_files_tampered_static_and_db_mismatch() {
        let base_vault = [
            (PLUGINS_DATA_MARKER, &b""[..]),
            (PLUGINS_DATA_DAT, &b"not-factory-dat"[..]),
            (PLUGINS_DATA_DB, &b"live-db-bytes"[..]),
            (PLUGINS_DATA_TEMPLATE_DB, &b"not-factory-tpl"[..]),
        ];
        let base_live = [
            (PLUGINS_DATA_DB, &b"live-db-bytes"[..]),
            (PLUGINS_DATA_TEMPLATE_DB, &b"not-factory-tpl"[..]),
        ];

        // 1. 缺少 service_prune_state.json
        {
            let case = TempCase::new("missing_state");
            let ver =
                seed_unregistered_plugins_data(&case.0, "6.0.2.47", &base_live, &base_vault, None);
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(
                format!("{err:#}").contains("service_prune_state.json"),
                "{err:#}"
            );
        }

        // 2. source_version 缺失或跨版本不匹配
        {
            let case = TempCase::new("bad_src_ver");
            let ver = seed_unregistered_plugins_data(
                &case.0,
                "6.0.2.47",
                &base_live,
                &base_vault,
                Some(registered_state("6.0.2.30")),
            );
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(format!("{err:#}").contains("跨版本隔离拦截"), "{err:#}");
        }
        {
            let case = TempCase::new("missing_src_ver");
            let mut st = registered_state("6.0.2.47");
            st.source_version = None;
            let ver = seed_unregistered_plugins_data(
                &case.0,
                "6.0.2.47",
                &base_live,
                &base_vault,
                Some(st),
            );
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(format!("{err:#}").contains("source_version"), "{err:#}");
        }

        // 3. 存在 pending_purge 或无关 pending_ops
        {
            let case = TempCase::new("pending_purge");
            let mut st = registered_state("6.0.2.47");
            st.pending_purge = Some((false, "XaAppStore.exe".into()));
            let ver = seed_unregistered_plugins_data(
                &case.0,
                "6.0.2.47",
                &base_live,
                &base_vault,
                Some(st),
            );
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(format!("{err:#}").contains("永久清理"), "{err:#}");
        }
        {
            let case = TempCase::new("unrelated_wal");
            let mut st = registered_state("6.0.2.47");
            st.pending_ops = vec![PendingOp::MoveToVault {
                rel_path: "XaAppStore.exe".into(),
                is_old_version: false,
            }];
            let ver = seed_unregistered_plugins_data(
                &case.0,
                "6.0.2.47",
                &base_live,
                &base_vault,
                Some(st),
            );
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(format!("{err:#}").contains("写前操作日志"), "{err:#}");
        }

        // 4. 存在其他未登记孤儿文件
        {
            let case = TempCase::new("other_orphan");
            let ver = seed_unregistered_plugins_data(
                &case.0,
                "6.0.2.47",
                &base_live,
                &base_vault,
                Some(registered_state("6.0.2.47")),
            );
            fs::write(
                backup::vault_root_for(&ver).join("files/UnexpectedOrphan.dll"),
                b"orphan",
            )
            .unwrap();
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(format!("{err:#}").contains("未登记的备份"), "{err:#}");
        }

        // 5. 保险箱备份残缺（少 rubbish.dat）
        {
            let case = TempCase::new("incomplete_vault");
            let ver = seed_unregistered_plugins_data(
                &case.0,
                "6.0.2.47",
                &base_live,
                &[
                    (PLUGINS_DATA_MARKER, b""),
                    (PLUGINS_DATA_DB, b"live-db-bytes"),
                    (PLUGINS_DATA_TEMPLATE_DB, b"not-factory-tpl"),
                ],
                Some(registered_state("6.0.2.47")),
            );
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(format!("{err:#}").contains("备份不完整"), "{err:#}");
        }

        // 6. 现用目录含额外文件（如 rubbish.db-wal）
        {
            let case = TempCase::new("extra_wal_file");
            let ver = seed_unregistered_plugins_data(
                &case.0,
                "6.0.2.47",
                &[
                    (PLUGINS_DATA_DB, b"live-db-bytes"),
                    (PLUGINS_DATA_TEMPLATE_DB, b"not-factory-tpl"),
                    ("rubbish.db-wal", b"wal"),
                ],
                &base_vault,
                Some(registered_state("6.0.2.47")),
            );
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(format!("{err:#}").contains("额外文件"), "{err:#}");
        }

        // 7. 静态文件摘要与 6.0.2.47 出厂不符
        {
            let case = TempCase::new("tampered_static");
            let ver = seed_unregistered_plugins_data(
                &case.0,
                "6.0.2.47",
                &base_live,
                &base_vault,
                Some(registered_state("6.0.2.47")),
            );
            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            assert!(format!("{err:#}").contains("出厂摘要不符"), "{err:#}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_reparse_point_junction_on_live_or_vault_plugins_data() {
        // 子例 A：保险箱 files\Plugins\data 为 NTFS 目录联接
        {
            let case = TempCase::new("reparse_vault");
            let ver = case.0.join("6.0.2.47");
            let target_real = case.0.join("external_target");
            fs::create_dir_all(&target_real).unwrap();
            fs::write(target_real.join(PLUGINS_DATA_DB), b"db").unwrap();

            let vault = backup::vault_root_for(&ver);
            fs::create_dir_all(vault.join("files/Plugins")).unwrap();
            fs::write(vault.join("files/XaAppStore.exe"), b"registered").unwrap();
            save_state_to_disk(&ver, &registered_state("6.0.2.47")).unwrap();
            let vault_data = vault.join("files").join(PLUGINS_DATA_REL);
            let status = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &vault_data.to_string_lossy(),
                    &target_real.to_string_lossy(),
                ])
                .status()
                .unwrap();
            assert!(status.success(), "创建保险箱测试目录联接失败");

            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("安全护栏拦截")
                    && (msg.contains("符号链接") || msg.contains("重解析点")),
                "保险箱重解析点/目录联接必须被安全护栏拦截: {msg}"
            );
            let _ = fs::remove_dir(&vault_data);
        }

        // 子例 B：现用目录 Plugins\data 为 NTFS 目录联接
        {
            let case = TempCase::new("reparse_live");
            let ver = case.0.join("6.0.2.47");
            let target_real = case.0.join("external_live_target");
            fs::create_dir_all(&target_real).unwrap();
            fs::write(target_real.join(PLUGINS_DATA_DB), b"db").unwrap();

            let vault = backup::vault_root_for(&ver);
            let vault_data = vault.join("files").join(PLUGINS_DATA_REL);
            fs::create_dir_all(&vault_data).unwrap();
            fs::write(vault_data.join(PLUGINS_DATA_MARKER), b"").unwrap();
            fs::write(vault_data.join(PLUGINS_DATA_DAT), b"dat").unwrap();
            fs::write(vault_data.join(PLUGINS_DATA_DB), b"db").unwrap();
            fs::write(vault_data.join(PLUGINS_DATA_TEMPLATE_DB), b"tpl").unwrap();
            fs::write(vault.join("files/XaAppStore.exe"), b"registered").unwrap();
            save_state_to_disk(&ver, &registered_state("6.0.2.47")).unwrap();

            fs::create_dir_all(ver.join("Plugins")).unwrap();
            let live_data = ver.join(PLUGINS_DATA_REL);
            let status = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &live_data.to_string_lossy(),
                    &target_real.to_string_lossy(),
                ])
                .status()
                .unwrap();
            assert!(status.success(), "创建现用目录测试目录联接失败");

            let err = inspect_partial_vault_recovery(&ver, true).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("安全护栏拦截")
                    && (msg.contains("符号链接") || msg.contains("重解析点")),
                "现用目录重解析点/目录联接必须被安全护栏拦截: {msg}"
            );
            let _ = fs::remove_dir(&live_data);
        }
    }
}
