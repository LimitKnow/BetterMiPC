//! 快照仅提供只读证据和可选的配置。没有把归档解包回产品目录的接口。
use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use backup::UPGRADE_HISTORY as HISTORY;
const INDEX: &str = "snapshot.json";
const UNKNOWN_SOURCE: &str = "unknown";
static SERIAL: AtomicU64 = AtomicU64::new(1);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    schema: u32,
    source: String,
    root_id: String,
    files_only: bool,
    before_install: bool,
    vault: Option<String>,
    has_config: bool,
    pub(super) data_bytes: u64,
    items: BTreeMap<String, [u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct Profile {
    pub id: String,
    pub source_version: String,
    pub before_install: bool,
    pub created_at: String,
    pub summary: String,
}

impl Profile {
    pub fn title(&self) -> String {
        let phase = if self.before_install {
            "升级前"
        } else {
            "覆盖后"
        };
        let short = self.id.get(..12).unwrap_or(&self.id);
        let mut parts = vec![format!("{} · {phase}", self.source_version)];
        if !self.created_at.is_empty() {
            parts.push(self.created_at.clone());
        }
        if !self.summary.is_empty() {
            parts.push(self.summary.clone());
        }
        parts.push(short.to_string());
        parts.join(" · ")
    }
}

pub(super) struct StagingDir(Option<PathBuf>);

impl StagingDir {
    pub(super) fn new(parent: &Path) -> Result<Self> {
        let tick = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let rel = format!(
            ".pending-{}-{tick}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        );
        let tmp = backup::safe_join_under(parent, &rel)?;
        fs::create_dir(&tmp)?;
        let guard = Self(Some(tmp));
        backup::ensure_trusted_vault_dir(guard.path())?;
        Ok(guard)
    }

    pub(super) fn path(&self) -> &Path {
        self.0.as_deref().expect("staging directory active")
    }

    pub(super) fn publish(mut self, dest: &Path, err_msg: &'static str) -> Result<()> {
        let tmp = self.0.as_ref().expect("staging directory active");
        fs::rename(tmp, dest).context(err_msg)?;
        self.0 = None;
        Ok(())
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

pub(super) fn root_id(dir: &Path) -> Result<String> {
    let root = fs::canonicalize(dir.parent().context("目录缺少安装根")?)?;
    Ok(hash(
        root.to_str()
            .context("安装根路径无法识别")?
            .to_lowercase()
            .as_bytes(),
    ))
}

fn history_for(dir: &Path, source: &str) -> Result<PathBuf> {
    let base = dir.parent().context("目录缺少安装根")?;
    backup::safe_join_under(base, &format!("{HISTORY}/{source}"))
}

fn checked_id(id: &str) -> Result<()> {
    ensure!(valid_id(id), "需要完整的 64 位小写快照编号");
    Ok(())
}

#[cfg(windows)]
fn format_local_time(time: std::time::SystemTime) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FileTimeToLocalFileTime(
            lp_file_time: *const FILETIME,
            lp_local_file_time: *mut FILETIME,
        ) -> i32;
        fn FileTimeToSystemTime(
            lp_file_time: *const FILETIME,
            lp_system_time: *mut SYSTEMTIME,
        ) -> i32;
    }

    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let Ok(dur) = time.duration_since(std::time::UNIX_EPOCH) else {
        return String::new();
    };
    let ticks = (dur.as_secs().saturating_mul(10_000_000))
        .saturating_add(u64::from(dur.subsec_nanos() / 100))
        .saturating_add(EPOCH_DIFF_100NS);
    let utc = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut local = FILETIME::default();
    let mut st = SYSTEMTIME::default();
    // SAFETY: 均为栈上 POD 结构体有效指针。
    let ok = unsafe {
        FileTimeToLocalFileTime(&utc, &mut local) != 0 && FileTimeToSystemTime(&local, &mut st) != 0
    };
    if !ok {
        return String::new();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute
    )
}

#[cfg(not(windows))]
fn format_local_time(_time: std::time::SystemTime) -> String {
    String::new()
}

fn summarize_config(cfg: &SlimmerConfig) -> String {
    let ui = &cfg.ui;
    let ui_active = [
        ui.top_app_store,
        ui.top_migrate,
        ui.nav_feedback,
        ui.home_banner,
        ui.home_cleaner,
        ui.home_boot_boost,
        ui.home_driver,
        ui.home_perf_mode,
        ui.home_battery,
        ui.cc_perf_mode,
        ui.tool_display,
        ui.tool_cleaner,
        ui.tool_boot_boost,
    ]
    .into_iter()
    .filter(|a| a.is_active())
    .count();
    let s = &cfg.services;
    let svc_active = [
        s.cleaner_boost,
        s.net_protect,
        s.app_store_bundle,
        s.aux_plugins_task,
        s.audio_cast,
        s.camera_stream,
        s.dist_handoff,
        s.osd,
        s.anti_resurrect,
        s.disk_cleanup,
    ]
    .into_iter()
    .filter(|m| m.is_active())
    .count();
    let opt_active = cfg.background_opt.active_count();
    if opt_active > 0 {
        format!("界面{ui_active}项 · 后台{svc_active}组 · 优化{opt_active}项")
    } else {
        format!("界面{ui_active}项 · 后台{svc_active}组")
    }
}

fn parse_migrated_config(path: &Path, vault: &str, offline: bool) -> Result<SlimmerConfig> {
    let config = backup::safe_join_under(
        path,
        &format!("{vault}/{}", super::super::APPLIED_CONFIG_NAME),
    )?;
    let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(config)?)?;
    // 旧配置缺少工具页或电池字段时，常规反序列化可能默认移除。迁移只能复用显式选择。
    let ui = raw
        .get_mut("ui")
        .and_then(|v| v.as_object_mut())
        .context("快照缺少界面选择")?;
    for name in [
        "tool_display",
        "tool_cleaner",
        "tool_boot_boost",
        "home_battery",
    ] {
        ui.entry(name).or_insert_with(|| "keep".into());
    }
    let old: SlimmerConfig = serde_json::from_value(raw)?;
    ensure!(old.files_only == offline, "不能跨在线/离线模式迁移");
    // 只传递白名单选项。互联自愈、后台优化新开关（宿主/手势/远程桌面/AI/OSD静默等待）与旧版本清理均不自动迁移，须另行确认。
    Ok(SlimmerConfig {
        ui: old.ui,
        services: old.services,
        background_opt: crate::config::BackgroundOptConfig::all_keep(),
        lan_continuity_fix: false,
        files_only: offline,
    })
}

fn is_allowed_vault_name(vault: &str, source: &str) -> bool {
    if matches!(
        vault,
        backup::VAULT_DIR_NAME | backup::LEGACY_VAULT_DIR_NAME
    ) {
        return true;
    }
    process::is_supported_version(source)
        && source != process::VERSION_60039
        && vault == format!("{}_{source}", backup::VAULT_DIR_NAME)
}

impl Snapshot {
    pub(super) fn collect_with_source(
        source_dir: &Path,
        source_tag: &str,
        files_only: bool,
        before_install: bool,
        has_config: bool,
        extras: Vec<String>,
    ) -> Result<Self> {
        let root = source_dir.parent().context("缺少安装根")?;
        let mut items = BTreeMap::new();
        let mut data_bytes = 0u64;
        let vault = if source_tag == UNKNOWN_SOURCE {
            backup::shared_vault_for(source_dir)
        } else {
            backup::vault_root_for(source_dir)
        };
        let vault = if vault.try_exists()? {
            let name = vault
                .file_name()
                .and_then(|v| v.to_str())
                .context("保险箱名无效")?;
            ensure!(vault.is_dir(), "旧保险箱路径异常");
            ensure!(
                is_allowed_vault_name(name, source_tag),
                "旧保险箱名称与来源版本不符：{name}"
            );
            let (digest, size) = services::measure_backup(&vault)?;
            data_bytes = size;
            items.insert(name.to_owned(), digest);
            Some(name.to_owned())
        } else {
            None
        };
        let known_source = process::is_supported_version(source_tag);
        if known_source {
            for item in extras {
                let rel = format!("{source_tag}/{item}");
                let path = backup::safe_join_under(root, &rel)?;
                let (digest, size) = services::measure_backup(&path)?;
                data_bytes = data_bytes.checked_add(size).context("归档大小超出范围")?;
                ensure!(items.insert(rel, digest).is_none(), "归档中有重复路径");
            }
        } else {
            ensure!(extras.is_empty(), "未知来源快照不得包含版本目录文件");
        }
        Ok(Self {
            schema: 1,
            source: source_tag.into(),
            files_only,
            before_install,
            root_id: root_id(source_dir)?,
            vault,
            has_config: has_config && known_source,
            data_bytes,
            items,
        })
    }

    pub(super) fn id(&self) -> Result<String> {
        Ok(hash(&serde_json::to_vec(self)?))
    }

    pub(super) fn path(&self, dir: &Path) -> Result<PathBuf> {
        backup::safe_join_under(&history_for(dir, &self.source)?, &self.id()?)
    }

    fn validate(&self, dir: &Path, offline: bool, expected_source: &str) -> Result<()> {
        ensure!(
            self.schema == 1
                && self.source == expected_source
                && self.root_id == root_id(dir)?
                && self.files_only == offline,
            "快照的版本、安装根或操作范围不符"
        );
        if let Some(vault) = &self.vault {
            ensure!(
                is_allowed_vault_name(vault, &self.source) && self.items.contains_key(vault),
                "归档的保险箱索引异常"
            );
        } else {
            ensure!(!self.has_config, "归档缺少配置所在的保险箱");
        }
        if !process::is_supported_version(&self.source) {
            ensure!(!self.has_config, "未知来源快照禁止包含可迁移配置");
        }
        Ok(())
    }

    fn read_from(
        dir: &Path,
        id: &str,
        offline: bool,
        expected_source: &str,
    ) -> Result<(Self, PathBuf)> {
        checked_id(id)?;
        let path = backup::safe_join_under(&history_for(dir, expected_source)?, id)?;
        let bytes = fs::read(backup::safe_join_under(&path, INDEX)?)?;
        ensure!(hash(&bytes) == id, "快照清单摘要不符，拒绝载入");
        let snapshot: Self = serde_json::from_slice(&bytes)?;
        snapshot.validate(dir, offline, expected_source)?;
        Ok((snapshot, path))
    }

    fn verify(&self, path: &Path) -> Result<()> {
        for (rel, digest) in &self.items {
            let p = backup::safe_join_under(path, rel)?;
            ensure!(
                services::backup_fingerprint(&p)? == *digest,
                "归档内容校验失败：{rel}"
            );
        }
        Ok(())
    }

    /// 已有快照必须重新校验。新快照在创建暂存目录以前检查同卷可用容量（含元数据安全余量）。
    pub(super) fn preflight(&self, dir: &Path) -> Result<bool> {
        if self.path(dir)?.try_exists()? {
            let (existing, path) =
                Self::read_from(dir, &self.id()?, self.files_only, &self.source)?;
            existing.verify(&path)?;
            return Ok(true);
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
            let root: Vec<u16> = dir
                .parent()
                .context("缺少安装根")?
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut free = 0u64;
            // SAFETY: 目录以 NUL 结尾；仅请求调用者可用字节数。
            if unsafe {
                GetDiskFreeSpaceExW(
                    root.as_ptr(),
                    &mut free,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("无法读取归档所在卷的可用空间");
            }
            let margin = (self.data_bytes / 20).clamp(4 * 1024 * 1024, 64 * 1024 * 1024);
            let needed = self
                .data_bytes
                .saturating_add(serde_json::to_vec(self)?.len() as u64)
                .saturating_add(margin);
            ensure!(
                needed <= free,
                "空间不足，快照至少需要 {needed} 字节（含冗余余量），可用 {free} 字节"
            );
        }
        Ok(false)
    }

    pub(super) fn publish(&self, dir: &Path) -> Result<PathBuf> {
        let root = dir.parent().context("缺少安装根")?;
        let shelf = history_for(dir, &self.source)?;
        backup::ensure_trusted_vault_dir(shelf.parent().context("缺少归档目录")?)?;
        backup::ensure_trusted_vault_dir(&shelf)?;
        let dest = self.path(dir)?;
        if self.preflight(dir)? {
            return Ok(dest);
        }
        // 暂存目录没有合法快照编号，中途退出时 RAII Drop 会清理残留目录。
        let stage = StagingDir::new(&shelf)?;
        for rel in self.items.keys() {
            let input = backup::safe_join_under(root, rel)?;
            let output = backup::safe_join_under(stage.path(), rel)?;
            backup::copy_path_recursive(&input, &output)?;
        }
        self.verify(stage.path())?;
        backup::create_file_atomic(&stage.path().join(INDEX), &serde_json::to_vec(self)?)?;
        ensure!(!dest.try_exists()?, "快照目录已变化，请重新检查");
        stage.publish(&dest, "发布快照失败，原保险箱未移动")?;
        Ok(dest)
    }
}

pub(super) fn unknown_source_tag() -> &'static str {
    UNKNOWN_SOURCE
}

pub(super) fn profiles(dir: &Path, offline: bool, notes: &mut Vec<String>) -> Result<Vec<Profile>> {
    let current = version(dir)?;
    let mut found = Vec::new();
    for src in process::older_supported_versions(current).into_iter().rev() {
        let shelf = history_for(dir, src)?;
        if !shelf.try_exists()? {
            continue;
        }
        for entry in fs::read_dir(&shelf)? {
            let entry = entry?;
            let id = entry.file_name().to_string_lossy().into_owned();
            if !valid_id(&id) {
                if id.starts_with(".pending-") {
                    notes.push("有未发布的暂存目录，已跳过并保留。".into());
                }
                continue;
            }
            match Snapshot::read_from(dir, &id, offline, src) {
                Ok((snapshot, path)) if snapshot.has_config => {
                    let modified = entry.metadata()?.modified()?;
                    let summary = snapshot
                        .vault
                        .as_deref()
                        .and_then(|v| parse_migrated_config(&path, v, offline).ok())
                        .map(|cfg| summarize_config(&cfg))
                        .unwrap_or_default();
                    found.push((
                        modified,
                        Profile {
                            id,
                            source_version: src.to_owned(),
                            before_install: snapshot.before_install,
                            created_at: format_local_time(modified),
                            summary,
                        },
                    ));
                }
                Ok(_) => (),
                Err(err) => notes.push(format!("跳过快照 {} · {err:#}", &id[..12])),
            }
        }
    }
    found.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| {
                process::parse_version(&b.1.source_version)
                    .cmp(&process::parse_version(&a.1.source_version))
            })
            .then_with(|| a.1.id.cmp(&b.1.id))
    });
    Ok(found.into_iter().map(|(_, profile)| profile).collect())
}

pub(super) fn choices(dir: &Path, id: &str, offline: bool) -> Result<SlimmerConfig> {
    checked_id(id)?;
    let current = version(dir)?;
    for src in process::older_supported_versions(current).into_iter().rev() {
        let candidate = backup::safe_join_under(&history_for(dir, src)?, id)?;
        if candidate.try_exists()? {
            let (snapshot, path) = Snapshot::read_from(dir, id, offline, src)?;
            snapshot.verify(&path)?;
            ensure!(snapshot.has_config, "此快照没有保存的选择");
            let vault = snapshot.vault.context("缺少归档保险箱")?;
            return parse_migrated_config(&path, &vault, offline);
        }
    }
    anyhow::bail!("未找到可迁移的旧版快照，请重新检查")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_migrated_config_resets_all_background_opt_switches_and_lan_fix() {
        let root = std::env::temp_dir().join(format!(
            "bettermipc_archive_migrate_bgopt_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let vault_dir = root.join(backup::VAULT_DIR_NAME);
        fs::create_dir_all(&vault_dir).unwrap();

        let mut old = SlimmerConfig::recommended_remove();
        old.files_only = false;
        old.lan_continuity_fix = true;
        old.background_opt = crate::config::BackgroundOptConfig {
            disable_pchost: true,
            disable_gesture: true,
            disable_remote_desk: true,
            disable_ai_service: true,
            osd_quiet: true,
        };
        old.save_to_file(&vault_dir.join(crate::ops::APPLIED_CONFIG_NAME))
            .unwrap();

        let migrated = parse_migrated_config(&root, backup::VAULT_DIR_NAME, false).unwrap();
        assert_eq!(migrated.ui, old.ui);
        assert_eq!(migrated.services, old.services);
        assert!(!migrated.lan_continuity_fix);
        assert_eq!(
            migrated.background_opt,
            crate::config::BackgroundOptConfig::all_keep(),
            "跨版本迁移绝不可自动开启任何后台优化新开关"
        );
        assert!(parse_migrated_config(&root, backup::VAULT_DIR_NAME, true).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
